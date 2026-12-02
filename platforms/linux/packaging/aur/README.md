# Публикация `hop-bin` в AUR

Предварительно установите `base-devel` и `pacman-contrib` (для `updpkgsums`), а также добавьте свой SSH-ключ в профиль AUR.

## Порядок обновления и публикации

1. Клонируйте AUR-репозиторий:
   ```bash
   git clone ssh://aur@aur.archlinux.org/hop-bin.git
   cd hop-bin
   ```

2. Скопируйте `PKGBUILD` из `platforms/linux/packaging/aur/PKGBUILD` и обновите `pkgver` (при новом релизе).

3. Пересчитайте контрольную сумму архива из GitHub Releases и проверьте сборку локально:
   ```bash
   updpkgsums
   makepkg -si
   ```

4. Сгенерируйте `.SRCINFO` и отправьте изменения в AUR:
   ```bash
   makepkg --printsrcinfo > .SRCINFO
   git add PKGBUILD .SRCINFO
   git commit -m "Update hop-bin to $(grep '^pkgver=' PKGBUILD | cut -d= -f2)"
   git push origin master
   ```
