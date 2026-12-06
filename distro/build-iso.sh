#!/bin/bash
set -e

PROFILE_DIR="/cerberix-profile"
WORK_DIR="/tmp/cerberix-build"
OUT_DIR="/output"
VERSION="${CERBERIX_VERSION:-0.1.3}"
BUILD_CORES="${CERBERIX_BUILD_CORES:-4}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?(-rc[1-9][0-9]*)?$ ]] || exit 2
[[ "$BUILD_CORES" =~ ^[1-9][0-9]*$ ]] || exit 2
ISO="$OUT_DIR/cerberix-linux-$VERSION-x86_64.iso"
if [[ -e "$ISO" || -L "$ISO" ]]; then
    printf 'Refusing to overwrite %s\n' "$ISO" >&2
    exit 1
fi

echo "============================================"
echo " Cerberix Linux ISO Builder — XFCE Edition"
echo "============================================"

ARCHISO_PROFILE="/tmp/archiso-profile"
cp -r /usr/share/archiso/configs/releng "${ARCHISO_PROFILE}"

# Add our packages
cat "${PROFILE_DIR}/packages.x86_64" >> "${ARCHISO_PROFILE}/packages.x86_64"
sort -u "${ARCHISO_PROFILE}/packages.x86_64" -o "${ARCHISO_PROFILE}/packages.x86_64"
# Remove releng packages that conflict with our choices:
# virtualbox-guest-utils-nox conflicts with virtualbox-guest-utils (X11 version we want)
# systemd-resolvconf conflicts with openresolv (we prefer openresolv for VPN compat)
# broadcom-wl is no longer consistently available in Arch repos; do not let a
# stale releng entry block the desktop ISO build.
sed -i '/^grml-zsh-config$/d' "${ARCHISO_PROFILE}/packages.x86_64"
sed -i '/^virtualbox-guest-utils-nox$/d' "${ARCHISO_PROFILE}/packages.x86_64"
sed -i '/^systemd-resolvconf$/d' "${ARCHISO_PROFILE}/packages.x86_64"
sed -i '/^broadcom-wl$/d' "${ARCHISO_PROFILE}/packages.x86_64"

# Ship the package list on the live ISO so the installer reuses it verbatim
install -Dm644 "${PROFILE_DIR}/packages.x86_64" "${ARCHISO_PROFILE}/airootfs/etc/cerberix/packages.x86_64"
if [[ -d "$PROFILE_DIR/install-assets" ]]; then
    install -d "$ARCHISO_PROFILE/airootfs/usr/share/cerberix/install"
    install -m644 "$PROFILE_DIR/install-assets/"* "$ARCHISO_PROFILE/airootfs/usr/share/cerberix/install/"
fi

bash "${PROFILE_DIR}/check-image-state.sh" "${PROFILE_DIR}/rootfs"

# Overlay our custom rootfs (cerberix scripts, /etc/skel, systemd units, icons)
# build.sh stages this as /cerberix-profile/rootfs inside the container
if [ -d "${PROFILE_DIR}/rootfs" ]; then
    cp -a "${PROFILE_DIR}/rootfs/." "${ARCHISO_PROFILE}/airootfs/"
    chmod 755 "${ARCHISO_PROFILE}/airootfs/usr/local/bin/"cerberix-* 2>/dev/null || true
    chmod 755 "${ARCHISO_PROFILE}/airootfs/usr/local/bin/"{grep,egrep,fgrep} 2>/dev/null || true
fi

# Rebrand
sed -i 's/Arch Linux/Cerberix Linux/g' "${ARCHISO_PROFILE}/syslinux/"*.cfg 2>/dev/null || true
sed -i 's/Arch Linux/Cerberix Linux/g' "${ARCHISO_PROFILE}/efiboot/loader/entries/"*.conf 2>/dev/null || true
sed -i 's/Arch Linux/Cerberix Linux/g' "${ARCHISO_PROFILE}/grub/grub.cfg" 2>/dev/null || true
sed -i 's/ quiet splash/ loglevel=4 vmwgfx.enable_fbdev=1/g' "${ARCHISO_PROFILE}/syslinux/"*.cfg 2>/dev/null || true
sed -i 's/ quiet splash/ loglevel=4 vmwgfx.enable_fbdev=1/g' "${ARCHISO_PROFILE}/efiboot/loader/entries/"*.conf 2>/dev/null || true
sed -i 's/ quiet splash/ loglevel=4 vmwgfx.enable_fbdev=1/g' "${ARCHISO_PROFILE}/grub/grub.cfg" 2>/dev/null || true
rm -f "${ARCHISO_PROFILE}/efiboot/loader/entries/02-archiso-speech-linux.conf" 2>/dev/null
rm -f "${ARCHISO_PROFILE}/efiboot/loader/entries/03-archiso-memtest86+x64.conf" 2>/dev/null

sed -i 's/iso_name="archlinux"/iso_name="cerberix-linux"/' "${ARCHISO_PROFILE}/profiledef.sh"
sed -i 's/iso_label="ARCH_/iso_label="CERBERIX_/' "${ARCHISO_PROFILE}/profiledef.sh"
sed -i 's/iso_publisher="Arch Linux.*/iso_publisher="Cerberus Systems"/' "${ARCHISO_PROFILE}/profiledef.sh"
sed -i 's/iso_application="Arch Linux.*/iso_application="Cerberix Linux"/' "${ARCHISO_PROFILE}/profiledef.sh"
sed -i "s/^iso_version=.*/iso_version=\"$VERSION\"/" "${ARCHISO_PROFILE}/profiledef.sh"
if [[ "$VERSION" == *-rc* ]]; then
    sed -i "s/^airootfs_image_tool_options=.*/airootfs_image_tool_options=('-comp' 'zstd' '-Xcompression-level' '12' '-b' '1M' '-processors' '$BUILD_CORES')/" "${ARCHISO_PROFILE}/profiledef.sh"
fi

# mkarchiso only preserves exec bits for paths listed in file_permissions;
# inject our scripts into that array before the closing paren.
sed -i '/^)$/i\
  ["/usr/local/bin/cerberix-install"]="0:0:0755"\
  ["/usr/local/bin/cerberix-alerts"]="0:0:0755"\
  ["/usr/local/bin/cerberix-connect"]="0:0:0755"\
  ["/usr/local/bin/cerberix-firstboot"]="0:0:0755"\
  ["/usr/local/bin/cerberix-firewall"]="0:0:0755"\
  ["/usr/local/bin/cerberix-fw-setup"]="0:0:0755"\
  ["/usr/local/bin/cerberix-notify"]="0:0:0755"\
  ["/usr/local/bin/cerberix-rkhunter-check"]="0:0:0755"\
  ["/usr/local/bin/cerberix-scan-status"]="0:0:0755"\
  ["/usr/local/bin/cerberix-shield"]="0:0:0755"\
  ["/usr/local/bin/cerberix-update"]="0:0:0755"\
  ["/usr/local/bin/cerberix-window-snapping"]="0:0:0755"\
  ["/usr/local/bin/grep"]="0:0:0755"\
  ["/usr/local/bin/egrep"]="0:0:0755"\
  ["/usr/local/bin/fgrep"]="0:0:0755"' "${ARCHISO_PROFILE}/profiledef.sh"

# Live environment — boot to terminal, no LightDM
# LightDM only gets enabled on the INSTALLED system
# Show welcome message on login
cat > "${ARCHISO_PROFILE}/airootfs/etc/motd" << MOTDEOF

  ============================================
   Cerberix Linux $VERSION (Styx) — Live
  ============================================

   To install:  sudo cerberix-install

  ============================================

MOTDEOF

printf 'Cerberix Linux %s (Styx) - Live\n\n' "$VERSION" > "${ARCHISO_PROFILE}/airootfs/etc/issue"

# OS branding
cat > "${ARCHISO_PROFILE}/airootfs/etc/os-release" << OSEOF
NAME="Cerberix Linux"
ID=cerberix
ID_LIKE=arch
VERSION="$VERSION (Styx)"
VERSION_ID="$VERSION"
PRETTY_NAME="Cerberix Linux $VERSION (Styx)"
HOME_URL="https://cerberix.org"
OSEOF

# Installer script
mkdir -p "${ARCHISO_PROFILE}/airootfs/usr/local/bin"
cat > "${ARCHISO_PROFILE}/airootfs/usr/local/bin/cerberix-install" << 'INSTEOF'
#!/bin/bash
set -euo pipefail

BLUE='\033[1;34m'
GREEN='\033[1;32m'
RED='\033[1;31m'
NC='\033[0m'

msg() { echo -e "${GREEN}[*]${NC} $1"; }
err() { echo -e "${RED}[X]${NC} $1"; }

clear 2>/dev/null || true
echo -e "${BLUE}"
echo "  ============================================"
echo "   Cerberix Linux Installer"
echo "  ============================================"
echo -e "${NC}"

if [[ $EUID -ne 0 ]]; then err "Run as root: sudo cerberix-install"; exit 1; fi

echo "Available Disks:"
lsblk -d -o PATH,SIZE,MODEL,TYPE
echo ""
read -r -p "Install to whole disk (e.g. /dev/sda): " DISK
[[ -z "$DISK" ]] && exit 1
[[ "$DISK" != /dev/* ]] && DISK="/dev/$DISK"
DISK=$(readlink -e -- "$DISK") || { err "Disk not found"; exit 1; }

check_target() {
    local types mounts device_type mount_targets
    [[ -b "$DISK" ]] || { err "$DISK is not a block device"; return 1; }
    device_type=$(lsblk -dnro TYPE "$DISK") || return 1
    [[ "$device_type" == disk ]] || { err "$DISK is not a whole disk"; return 1; }
    types=$(lsblk -nro TYPE "$DISK") || return 1
    if grep -Eqv '^(disk|part)$' <<< "$types"; then
        err "$DISK has an active mapped device"
        return 1
    fi
    mounts=$(lsblk -nro MOUNTPOINTS "$DISK") || return 1
    mount_targets=$(findmnt -rn -o TARGET) || return 1
    if [[ "$mounts" =~ [^[:space:]] ]] || grep -Eq '^/mnt(/|$)' <<< "$mount_targets"; then
        err "A partition on $DISK or /mnt is already in use. Unmount it first."
        return 1
    fi
}
check_target
lsblk -o PATH,SIZE,MODEL,TYPE,MOUNTPOINTS "$DISK"

echo ""
echo -e "${RED}THIS WILL ERASE ALL DATA ON ${DISK}${NC}"
read -r -p "Type 'ERASE $DISK' to continue: " CONFIRM
[[ "$CONFIRM" == "ERASE $DISK" ]] || exit 1

echo ""
read -r -p "Username: " USERNAME
[[ -z "$USERNAME" ]] && USERNAME="cerberix"
if [[ ! "$USERNAME" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || getent passwd "$USERNAME" >/dev/null; then
    err "Choose a valid, unused local username."
    exit 1
fi
read -rs -p "Password: " USERPASS
echo ""
read -rs -p "Confirm password: " USERPASS_CONFIRM
echo ""
[[ -n "$USERPASS" && "$USERPASS" == "$USERPASS_CONFIRM" ]] || { err "Passwords must match and cannot be empty."; exit 1; }
unset USERPASS_CONFIRM

if [[ "$DISK" =~ [0-9]$ ]]; then PART="${DISK}p"; else PART="${DISK}"; fi

msg "Checking Arch package mirrors before changing the disk..."
pacman -Sy --noconfirm
check_target
msg "Partitioning..."
if [[ -d /sys/firmware/efi ]]; then
    BOOT_MODE="uefi"
    parted -s "$DISK" mklabel gpt
    parted -s "$DISK" mkpart ESP fat32 1MiB 513MiB
    parted -s "$DISK" set 1 esp on
    parted -s "$DISK" mkpart primary 513MiB 100%
    partprobe "$DISK"
    udevadm settle
    mkfs.fat -F32 "${PART}1"
else
    BOOT_MODE="bios"
    parted -s "$DISK" mklabel msdos
    parted -s "$DISK" mkpart primary ext4 1MiB 513MiB
    parted -s "$DISK" set 1 boot on
    parted -s "$DISK" mkpart primary ext4 513MiB 100%
    partprobe "$DISK"
    udevadm settle
    mkfs.ext4 -q -L BOOT "${PART}1"
fi

mkfs.ext4 -q -L CERBERIX "${PART}2"

msg "Mounting..."
mount "${PART}2" /mnt
trap 'if mountpoint -q /mnt; then umount -R /mnt; fi' EXIT
mkdir -p /mnt/boot
mount "${PART}1" /mnt/boot

msg "Installing base system (this takes a while)..."
# Reuse the same package list the live ISO was built from
mapfile -t PKGS < <(grep -vE '^[[:space:]]*(#|$)' /etc/cerberix/packages.x86_64)
pacstrap -K /mnt "${PKGS[@]}"

ASSETS=/usr/share/cerberix/install
if [[ -f "$ASSETS/startup-defaults.pkg.tar.zst" ]]; then
    install -d /mnt/var/lib/cerberix/install
    install -m644 "$ASSETS/"* /mnt/var/lib/cerberix/install/
    arch-chroot /mnt bash -e <<'PKGEOF'
cd /var/lib/cerberix/install
pacman-key --add gpg.asc
pacman-key --lsign-key 49840314FFF3DFE2D6E75439577040DEDD8E521E
pacman-key --verify startup-defaults.pkg.tar.zst.sig startup-defaults.pkg.tar.zst
if [[ -f desktop.pkg.tar.zst ]]; then
    pacman-key --verify desktop.pkg.tar.zst.sig desktop.pkg.tar.zst
    pacman -U --noconfirm ./startup-defaults.pkg.tar.zst ./desktop.pkg.tar.zst
else
    pacman -U --noconfirm ./startup-defaults.pkg.tar.zst
fi
if ! grep -qx '\[cerberix-extra\]' /etc/pacman.conf; then
    printf '\n[cerberix-extra]\nSigLevel = Required DatabaseOptional\nServer = https://repo.cerberix.org/$arch/\n' >> /etc/pacman.conf
fi
PKGEOF
fi

msg "Installing Cerberix customizations..."
for tool in /usr/local/bin/cerberix-*; do
    if [[ -f "$ASSETS/desktop.pkg.tar.zst" ]]; then
        case "$tool" in
            */cerberix-shield|*/cerberix-firstboot|*/cerberix-window-snapping|*/cerberix-firewall|*/cerberix-scan-status) continue ;;
        esac
    fi
    install -Dm755 "$tool" "/mnt$tool"
done
cp /usr/local/bin/grep /usr/local/bin/egrep /usr/local/bin/fgrep /mnt/usr/local/bin/ 2>/dev/null || true
chmod 755 /mnt/usr/local/bin/cerberix-* /mnt/usr/local/bin/{grep,egrep,fgrep} 2>/dev/null || true
[ -d /usr/share/cerberix ] && cp -r /usr/share/cerberix /mnt/usr/share/
[ -d /usr/share/backgrounds/cerberix ] && mkdir -p /mnt/usr/share/backgrounds && cp -r /usr/share/backgrounds/cerberix /mnt/usr/share/backgrounds/
cp -a /etc/skel/. /mnt/etc/skel/ 2>/dev/null || true
cp /etc/systemd/system/cerberix-*.service /mnt/etc/systemd/system/ 2>/dev/null || true
cp /etc/systemd/system/cerberix-*.timer /mnt/etc/systemd/system/ 2>/dev/null || true
if [[ -f "$ASSETS/desktop.pkg.tar.zst" ]]; then
    install -Dm644 /usr/share/applications/cerberix-connect.desktop \
        /mnt/usr/share/applications/cerberix-connect.desktop
    sed -i 's@^Exec=/usr/local/bin/@Exec=/usr/bin/@' \
        /mnt/etc/skel/.config/autostart/cerberix-{firstboot,shield}.desktop
    sed -i 's@/cerberix-shield\.desktop$@/cerberix-control-room.desktop@' \
        /mnt/etc/skel/.config/plank/dock1/launchers/cerberix-shield.dockitem
else
    cp /usr/share/applications/cerberix-*.desktop /mnt/usr/share/applications/ 2>/dev/null || true
fi
[ -f /etc/rkhunter.conf.local ] && cp /etc/rkhunter.conf.local /mnt/etc/rkhunter.conf.local
# Greeter background (only; /etc/lightdm/lightdm.conf is written later in the chroot block)
mkdir -p /mnt/etc/lightdm
[ -f /etc/lightdm/lightdm-gtk-greeter.conf ] && cp /etc/lightdm/lightdm-gtk-greeter.conf /mnt/etc/lightdm/

# Carry bounded journal retention into the installed system.
install -Dm644 /etc/systemd/journald.conf.d/60-cerberix-retention.conf \
    /mnt/etc/systemd/journald.conf.d/60-cerberix-retention.conf

msg "Generating fstab..."
genfstab -U /mnt > /mnt/etc/fstab

msg "Configuring system (locale, hostname, time)..."
arch-chroot /mnt /bin/bash -e <<CHROOT
ln -sf /usr/share/zoneinfo/America/New_York /etc/localtime
hwclock --systohc || true
echo "en_US.UTF-8 UTF-8" > /etc/locale.gen
locale-gen
echo "LANG=en_US.UTF-8" > /etc/locale.conf
echo "cerberix" > /etc/hostname
cat > /etc/hosts <<HOSTSEOF
127.0.0.1   localhost
::1         localhost
127.0.1.3   cerberix.localdomain cerberix
HOSTSEOF
CHROOT

# ---- User creation — done OUTSIDE the chroot heredoc so variable expansion is clean ----
msg "Creating groups..."
for g in wheel video audio input docker autologin; do
    arch-chroot /mnt getent group "$g" >/dev/null 2>&1 || arch-chroot /mnt groupadd -r "$g"
done

msg "Creating user ${USERNAME}..."
if ! arch-chroot /mnt useradd -m -G wheel,video,audio,input,docker,autologin -s /bin/bash "${USERNAME}"; then
    err "useradd failed for ${USERNAME} — aborting"
    exit 1
fi

msg "Setting password for ${USERNAME}..."
if ! printf '%s:%s\n' "${USERNAME}" "${USERPASS}" | arch-chroot /mnt chpasswd; then
    err "chpasswd failed for ${USERNAME} — aborting"
    exit 1
fi

unset USERPASS

# ---- Sanity check: confirm the account is usable before we continue ----
msg "Verifying user account..."
if ! arch-chroot /mnt getent passwd "${USERNAME}" >/dev/null; then
    err "CRITICAL: ${USERNAME} not in /etc/passwd"; exit 1
fi
USER_HASH=$(arch-chroot /mnt awk -F: -v u="${USERNAME}" '$1==u{print $2}' /etc/shadow)
case "$USER_HASH" in
    ''|'!'|'*'|'!!')
        err "CRITICAL: ${USERNAME} has no valid password hash in /etc/shadow (got: '$USER_HASH')"
        err "This means chpasswd failed. Aborting so you don't boot into a broken install."
        exit 1 ;;
esac
msg "User ${USERNAME} verified: valid shadow hash present"

msg "Configuring sudo, LightDM, and the firewall..."
cp --remove-destination /etc/os-release /mnt/etc/os-release
arch-chroot /mnt /bin/bash -e <<CHROOT
echo "%wheel ALL=(ALL:ALL) ALL" > /etc/sudoers.d/wheel
chmod 440 /etc/sudoers.d/wheel

mkdir -p /etc/lightdm
cat > /etc/lightdm/lightdm.conf <<LDMEOF2
[LightDM]
logind-check-graphical=false

[Seat:*]
user-session=xfce
session-wrapper=/etc/lightdm/Xsession
greeter-session=lightdm-gtk-greeter
LDMEOF2

# VMware guests can otherwise boot to a dark console/greeter while vmwgfx is
# still negotiating framebuffer handoff with Fusion/Workstation.
mkdir -p /etc/modprobe.d
cat > /etc/modprobe.d/vmware.conf <<VMWAREEOF
options vmwgfx enable_fbdev=1
VMWAREEOF

# GRUB
sed -i 's/GRUB_DISTRIBUTOR=.*/GRUB_DISTRIBUTOR="Cerberix"/' /etc/default/grub
sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT=.*/GRUB_CMDLINE_LINUX_DEFAULT="loglevel=4 vmwgfx.enable_fbdev=1"/' /etc/default/grub
if [[ "$BOOT_MODE" == "uefi" ]]; then
    grub-install --target=x86_64-efi --efi-directory=/boot --bootloader-id=Cerberix
else
    grub-install --target=i386-pc ${DISK}
fi
grub-mkconfig -o /boot/grub/grub.cfg

# Enable services
systemctl enable NetworkManager
systemctl enable lightdm
systemctl enable bluetooth
systemctl enable docker
sed -i 's/^ENABLED=.*/ENABLED=yes/' /etc/ufw/ufw.conf
grep -qx 'ENABLED=yes' /etc/ufw/ufw.conf
systemctl enable ufw
systemctl enable vmtoolsd 2>/dev/null || true
systemctl enable haveged 2>/dev/null || true
systemctl disable NetworkManager-wait-online.service 2>/dev/null || true
systemctl disable syslog-ng.service syslog-ng@default.service 2>/dev/null || true

# Enable Cerberix timers (daily rkhunter scan, delayed update check)
systemctl enable cerberix-rkhunter.timer 2>/dev/null || true
systemctl enable cerberix-update.timer 2>/dev/null || true

rm -f /etc/arch-release

# SSH hardening (drop-in so upstream updates don't clobber it)
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/50-cerberix-hardening.conf <<'SSHEOF'
# Cerberix SSH hardening
PermitRootLogin no
PasswordAuthentication yes
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
Protocol 2
SSHEOF

# AppArmor (enable service + kernel LSM order)
systemctl enable apparmor.service 2>/dev/null || true
if [ -f /etc/default/grub ]; then
    if ! grep -q 'apparmor' /etc/default/grub; then
        sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT="\(.*\)"/GRUB_CMDLINE_LINUX_DEFAULT="\1 lsm=landlock,lockdown,yama,integrity,apparmor,bpf"/' /etc/default/grub
        grub-mkconfig -o /boot/grub/grub.cfg 2>/dev/null || true
    fi
fi

# NetworkManager MAC address randomization
mkdir -p /etc/NetworkManager/conf.d
cat > /etc/NetworkManager/conf.d/00-cerberix-mac-randomization.conf <<'NMEOF'
[connection-mac-randomization]
wifi.cloned-mac-address=random
ethernet.cloned-mac-address=preserve

[device-mac-randomization]
wifi.scan-rand-mac-address=yes
NMEOF

CHROOT

msg "Cleaning up..."
umount -R /mnt

echo ""
echo -e "${GREEN}============================================${NC}"
echo -e "${GREEN} Cerberix Linux installed!${NC}"
echo -e "${GREEN} Remove ISO and reboot.${NC}"
echo -e "${GREEN} Username: ${USERNAME}${NC}"
echo -e "${GREEN} Sign in to the XFCE desktop with the account you created.${NC}"
echo -e "${GREEN}============================================${NC}"
INSTEOF
chmod 755 "${ARCHISO_PROFILE}/airootfs/usr/local/bin/cerberix-install"

# VMware support
mkdir -p "${ARCHISO_PROFILE}/airootfs/etc/modprobe.d"
cat > "${ARCHISO_PROFILE}/airootfs/etc/modprobe.d/vmware.conf" << 'VMEOF'
options vmwgfx enable_fbdev=1
VMEOF

echo ""
echo "Building ISO..."
mkarchiso -v -w "${WORK_DIR}" -o "${OUT_DIR}" "${ARCHISO_PROFILE}"

echo ""
echo "============================================"
echo " Cerberix Linux XFCE ISO built!"
ls -lh "$ISO"
echo "============================================"
