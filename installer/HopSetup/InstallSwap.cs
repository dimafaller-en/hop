namespace HopSetup;

/// <summary>Переставляет подготовленные файлы, сохраняя прежние (и config/logs) до завершения установки.</summary>
internal sealed class InstallSwap(string target, string stage, string backup, string executable, params string[] preservedDirs)
{
    readonly record struct Rename(string Source, string Destination, bool Directory);

    readonly List<Rename> _renames = [];
    bool _ownsStage;
    bool _ownsBackup;
    bool _canCleanUp;
    bool _keepBackupOnCommit;
    bool _committed;
    string? _shortcutBackup;

    public void CreateStage()
    {
        CreateEmptyDirectory(stage);
        _ownsStage = true;
    }

    public void Publish()
    {
        var prepared = ReadContents(stage);
        if (ReadAttributes(target) == null)
        {
            Move(stage, target, directory: true);
            return;
        }

        var installed = ReadContents(target);
        if (installed.Length > 0 && !installed.Any(entry => entry is FileInfo && IsExecutable(entry)))
        {
            if (!HasInterruptedUpdate())
                throw new SetupError("В папке Hop уже есть файлы, но нет Hop.exe. Переместите папку в безопасное место и нажмите «Повторить».");
            // Оставшиеся в Hop файлы могут дополнять резервную копию прошлого запуска.
            _keepBackupOnCommit = true;
        }

        // Обычный путь — два переименования. Чужой процесс может держать саму папку как рабочую.
        if (TryMove(target, backup, directory: true, attempts: 1))
        {
            _ownsBackup = true;
            Move(stage, target, directory: true);
            RestorePreservedDirsFromBackup();
            return;
        }

        CreateEmptyDirectory(backup);
        _ownsBackup = true;
        var preserve = new HashSet<string>(preservedDirs, StringComparer.OrdinalIgnoreCase);
        // Hop.exe уходит первым и возвращается последним, чтобы запуск не застал замену файлов; config/logs остаются на месте.
        foreach (var entry in installed.Where(e => !(e is DirectoryInfo && preserve.Contains(e.Name))).OrderByDescending(IsExecutable))
            Move(entry.FullName, Path.Combine(backup, entry.Name), entry is DirectoryInfo);
        if (Directory.EnumerateFileSystemEntries(target).Any(p => !preserve.Contains(Path.GetFileName(p))))
            throw new SetupError("Во время обновления в папке Hop появились файлы. Закройте программы, которые её используют, и нажмите «Повторить».");
        foreach (var entry in prepared.Where(e => !(e is DirectoryInfo && preserve.Contains(e.Name))).OrderBy(IsExecutable))
            Move(entry.FullName, Path.Combine(target, entry.Name), entry is DirectoryInfo);
    }

    void RestorePreservedDirsFromBackup()
    {
        foreach (var name in preservedDirs)
        {
            var src = Path.Combine(backup, name);
            if (!IsPlainDirectory(ReadAttributes(src))) continue;
            var dst = Path.Combine(target, name);
            if (ReadAttributes(dst) == null)
                Move(src, dst, directory: true);
        }
    }

    public void PublishShortcut(string path, string prepared, string previous)
    {
        RejectLink(path);
        if (ReadAttributes(path) != null)
        {
            Move(path, previous, directory: false);
            _shortcutBackup = previous;
        }
        Move(prepared, path, directory: false);
    }

    bool HasInterruptedUpdate()
    {
        const string oldPrefix = "Hop.old-";
        var parent = Path.GetDirectoryName(target)!;
        foreach (var old in Directory.EnumerateDirectories(parent, oldPrefix + "*"))
        {
            var suffix = Path.GetFileName(old)[oldPrefix.Length..];
            if (!Guid.TryParseExact(suffix, "N", out _)) continue;
            var previousStage = Path.Combine(parent, "Hop.new-" + suffix);
            if (IsPlainDirectory(ReadAttributes(old)) && IsPlainDirectory(ReadAttributes(previousStage)) &&
                IsPlainFile(Path.Combine(old, executable)) && IsPlainFile(Path.Combine(previousStage, executable)))
                return true;
        }
        return false;
    }

    bool IsExecutable(FileSystemInfo entry) => entry.Name.Equals(executable, StringComparison.OrdinalIgnoreCase);

    static FileSystemInfo[] ReadContents(string path)
    {
        CheckDirectory(path);
        var entries = new DirectoryInfo(path).GetFileSystemInfos();
        foreach (var entry in entries)
        {
            RejectLink(entry.FullName, entry.Attributes);
            if (entry is DirectoryInfo) ReadContents(entry.FullName);
        }
        return entries;
    }

    void Move(string source, string destination, bool directory)
    {
        if (TryMove(source, destination, directory, attempts: 15)) return;
        throw new SetupError($"Не удалось переместить «{Path.GetFileName(source)}». Закройте программы, в которых открыты файлы Hop, и нажмите «Повторить».");
    }

    bool TryMove(string source, string destination, bool directory, int attempts)
    {
        if (!TryRename(new(source, destination, directory), attempts)) return false;
        _renames.Add(new(source, destination, directory));
        return true;
    }

    static bool TryRename(Rename rename, int attempts)
    {
        for (var attempt = 0; attempt < attempts; attempt++)
        {
            try
            {
                CheckDirectory(Path.GetDirectoryName(rename.Source)!);
                CheckDirectory(Path.GetDirectoryName(rename.Destination)!);
                RejectLink(rename.Source);
                if (ReadAttributes(rename.Destination) != null) return false;
                if (rename.Directory) Directory.Move(rename.Source, rename.Destination);
                else File.Move(rename.Source, rename.Destination);
                return true;
            }
            catch (SetupError) { return false; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (attempt + 1 < attempts) Thread.Sleep(300);
            }
        }
        return false;
    }

    public void Commit()
    {
        _canCleanUp = true;
        _committed = true;
    }

    public bool RollBack()
    {
        if (_canCleanUp) return true;
        for (var i = _renames.Count - 1; i >= 0; i--)
        {
            var rename = _renames[i];
            if (!TryRename(new(rename.Destination, rename.Source, rename.Directory), attempts: 15)) return false;
        }
        _canCleanUp = true;
        return true;
    }

    public void Cleanup()
    {
        // После неудачного отката обе рабочие папки могут понадобиться для восстановления.
        if (!_canCleanUp) return;
        if (_ownsStage) TryDeleteOwnedDirectory(stage);
        if (_ownsBackup && !(_committed && _keepBackupOnCommit)) TryDeleteOwnedDirectory(backup);
        if (_committed && _shortcutBackup is { } shortcut)
        {
            try { File.Delete(shortcut); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    static void TryDeleteOwnedDirectory(string path)
    {
        try
        {
            CheckDirectory(Path.GetDirectoryName(path)!);
            if (IsPlainDirectory(ReadAttributes(path)))
                Directory.Delete(path, recursive: true);
        }
        catch (Exception ex) when (ex is SetupError or IOException or UnauthorizedAccessException) { }
    }

    static FileAttributes? ReadAttributes(string path)
    {
        try { return File.GetAttributes(path); }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return null; }
    }

    static bool IsPlainDirectory(FileAttributes? attributes) =>
        attributes is { } value && (value & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == FileAttributes.Directory;

    static bool IsPlainFile(string path) =>
        ReadAttributes(path) is { } value && (value & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0;

    static void RejectLink(string path) => RejectLink(path, ReadAttributes(path));

    static void RejectLink(string path, FileAttributes? attributes)
    {
        if (attributes is { } value && value.HasFlag(FileAttributes.ReparsePoint))
            throw new SetupError($"«{Path.GetFileName(path)}» — ссылка на другой файл или папку. Переместите ссылку в безопасное место и нажмите «Повторить».");
    }

    static void CheckDirectory(string path)
    {
        if (!IsPlainDirectory(ReadAttributes(path)))
            throw new SetupError($"Не удалось открыть папку «{path}». Проверьте путь и нажмите «Повторить».");
    }

    public static void EnsureDirectory(string path)
    {
        var attributes = ReadAttributes(path);
        if (attributes == null) Directory.CreateDirectory(path);
        if (!IsPlainDirectory(ReadAttributes(path)))
            throw new SetupError($"Не удалось открыть папку «{path}». Проверьте путь и нажмите «Повторить».");
    }

    static void CreateEmptyDirectory(string path)
    {
        CheckDirectory(Path.GetDirectoryName(path)!);
        if (ReadAttributes(path) != null)
            throw new SetupError($"Папка «{path}» уже есть. Нажмите «Повторить».");
        Directory.CreateDirectory(path);
    }
}
