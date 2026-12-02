using System.Buffers.Binary;
using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace HopSetup;

/// <summary>
/// Программа лежит в хвосте файла установщика: [сам установщик][архив tar в Brotli][подпись конца].
/// Хвост читается как обычный файл, поэтому окно появляется сразу и не ждёт, пока распакуется архив.
/// </summary>
internal sealed class Payload
{
    static readonly byte[] Magic = "HOPPAY1"u8.ToArray();
    static readonly int FooterSize = 8 + 32 + 8 + 16 + Magic.Length;

    public required string ExePath { get; init; }
    public required long HeadLength { get; init; }
    public required long ArchiveLength { get; init; }
    public required byte[] Sha256 { get; init; }
    public required long UnpackedBytes { get; init; }
    public required Version Version { get; init; }

    /// <summary>Читает подпись в конце файла. null — подписи нет. Подпись есть, но числа в ней неверные — <see cref="DamagedException"/>.</summary>
    public static Payload? TryRead(string exePath)
    {
        using var file = File.OpenRead(exePath);
        if (file.Length < FooterSize) return null;
        file.Seek(-FooterSize, SeekOrigin.End);
        Span<byte> f = stackalloc byte[FooterSize];
        file.ReadExactly(f);
        if (!f[^Magic.Length..].SequenceEqual(Magic)) return null;
        var archive = BinaryPrimitives.ReadInt64LittleEndian(f);
        if (archive <= 0 || archive > file.Length - FooterSize || !Version.TryParse(Encoding.ASCII.GetString(f.Slice(48, 16)).TrimEnd('\0'), out var version))
            throw new DamagedException();
        return new Payload
        {
            ExePath = exePath,
            HeadLength = file.Length - FooterSize - archive,
            ArchiveLength = archive,
            Sha256 = f.Slice(8, 32).ToArray(),
            UnpackedBytes = BinaryPrimitives.ReadInt64LittleEndian(f[40..]),
            Version = version,
        };
    }

    /// <summary>Сам установщик без архива. Копия для удаления программы.</summary>
    public static void WriteStub(string sourceExe, long headLength, string target)
    {
        using var from = File.OpenRead(sourceExe);
        using var to = File.Create(target);
        var buffer = new byte[1 << 20];
        var left = headLength;
        while (left > 0)
        {
            var n = from.Read(buffer, 0, (int)Math.Min(left, buffer.Length));
            if (n == 0) throw new EndOfStreamException();
            to.Write(buffer, 0, n);
            left -= n;
        }
    }

    /// <summary>Распаковывает в папку. Несовпадение контрольной суммы или обрыв архива — <see cref="DamagedException"/>.</summary>
    public void Extract(string target, Action<long> onBytes, CancellationToken token)
    {
        using var file = new FileStream(ExePath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, FileOptions.SequentialScan);
        file.Seek(HeadLength, SeekOrigin.Begin);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var bounded = new HashedRange(file, ArchiveLength, hash);
        var root = Path.GetFullPath(target);
        long done = 0;
        var buffer = new byte[1 << 18];
        try
        {
            using var brotli = new BrotliStream(bounded, CompressionMode.Decompress, leaveOpen: true);
            using (var tar = new TarReader(brotli, leaveOpen: true))
            {
                while (tar.GetNextEntry(copyData: false) is { } entry)
                {
                    token.ThrowIfCancellationRequested();
                    var path = Path.GetFullPath(Path.Combine(root, entry.Name));
                    if (!Paths.IsInside(path, root) && path != root) throw new DamagedException();
                    if (entry.EntryType == TarEntryType.Directory) { Directory.CreateDirectory(path); continue; }
                    if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile) || entry.DataStream is not { } data) continue;
                    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                    using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16);
                    int n;
                    while ((n = data.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        output.Write(buffer, 0, n);
                        done += n;
                        onBytes(done);
                        token.ThrowIfCancellationRequested();
                    }
                }
            }
            brotli.CopyTo(Stream.Null);
        }
        // Испорченный архив Brotli и tar сообщают об этом разными исключениями.
        catch (InvalidOperationException) { throw new DamagedException(); }
        catch (ArgumentException) { throw new DamagedException(); }
        catch (InvalidDataException) { throw new DamagedException(); }
        catch (FormatException) { throw new DamagedException(); }
        catch (EndOfStreamException) { throw new DamagedException(); }
        bounded.CopyTo(Stream.Null);
        if (!hash.GetHashAndReset().AsSpan().SequenceEqual(Sha256)) throw new DamagedException();
    }

    /// <summary>Режим сборки: приклеивает папку программы к копии этого exe. Вызывается из installer/build.ps1.</summary>
    public static int Pack(string folder, string target, string versionText, int quality)
    {
        var version = Version.Parse(versionText);
        var self = Environment.ProcessPath!;
        var tarPath = target + ".tar";
        long unpacked = Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories).Sum(f => new FileInfo(f).Length);
        using (var tarFile = File.Create(tarPath)) TarFile.CreateFromDirectory(folder, tarFile, includeBaseDirectory: false);

        File.Copy(self, target, overwrite: true);
        using var output = new FileStream(target, FileMode.Open, FileAccess.Write);
        output.Seek(0, SeekOrigin.End);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long archive = 0;
        using (var input = File.OpenRead(tarPath))
        using (var encoder = new BrotliEncoder(quality, 24))
        {
            var inBuf = new byte[1 << 20];
            var outBuf = new byte[1 << 21];
            int read;
            void Emit(int n) { output.Write(outBuf, 0, n); hash.AppendData(outBuf, 0, n); archive += n; }
            while ((read = input.Read(inBuf, 0, inBuf.Length)) > 0)
            {
                var src = inBuf.AsSpan(0, read);
                while (src.Length > 0)
                {
                    encoder.Compress(src, outBuf, out var used, out var written, isFinalBlock: false);
                    src = src[used..];
                    Emit(written);
                }
            }
            System.Buffers.OperationStatus status;
            do
            {
                status = encoder.Flush(outBuf, out var w);
                Emit(w);
            } while (status == System.Buffers.OperationStatus.DestinationTooSmall);
            do
            {
                status = encoder.Compress(ReadOnlySpan<byte>.Empty, outBuf, out _, out var w, isFinalBlock: true);
                Emit(w);
            } while (status == System.Buffers.OperationStatus.DestinationTooSmall);
        }
        File.Delete(tarPath);

        Span<byte> footer = stackalloc byte[FooterSize];
        BinaryPrimitives.WriteInt64LittleEndian(footer, archive);
        hash.GetHashAndReset().CopyTo(footer[8..]);
        BinaryPrimitives.WriteInt64LittleEndian(footer[40..], unpacked);
        Encoding.ASCII.GetBytes(version.ToString(), footer.Slice(48, 16));
        Magic.CopyTo(footer[64..]);
        output.Write(footer);
        return 0;
    }

    sealed class HashedRange(Stream inner, long length, IncrementalHash hash) : Stream
    {
        long _left = length;
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer)
        {
            if (_left <= 0) return 0;
            var n = inner.Read(buffer[..(int)Math.Min(buffer.Length, _left)]);
            if (n == 0) throw new EndOfStreamException();
            hash.AppendData(buffer[..n]);
            _left -= n;
            return n;
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}

internal sealed class DamagedException : Exception;
