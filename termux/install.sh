#!/data/data/com.termux/files/usr/bin/bash
# Installs nb, nb-daemon and the launcher into Termux.
# Usage: bash install.sh   (from the unpacked nb-termux archive)
set -euo pipefail

: "${PREFIX:?run this inside Termux}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# A 64-bit kernel often runs a 32-bit Android userland, so ask Android, not uname.
case "$(getprop ro.product.cpu.abi)" in
  arm64-v8a) arch=aarch64 ;;
  armeabi-v7a | armeabi) arch=armv7 ;;
  *)
    echo "unsupported CPU: $(getprop ro.product.cpu.abi)" >&2
    exit 1 ;;
esac

# Android has no /etc/resolv.conf. The daemon reads the one from this package instead.
pkg install -y resolv-conf

install -Dm700 "$here/nb-$arch" "$PREFIX/bin/nb"
install -Dm700 "$here/nb-daemon-$arch" "$PREFIX/bin/nb-daemon"
install -Dm700 "$here/netbird-termux" "$PREFIX/bin/netbird-termux"
install -Dm700 "$here/nb-tun-check" "$PREFIX/bin/nb-tun-check"

echo
echo "Installed. Start the daemon in one Termux session:  netbird-termux"
echo "Then connect from a second session:                 nb up"
echo "On a rooted device, for all apps instead of a proxy: NB_MODE=tun netbird-termux"
echo
echo "To log in to this device from your other peers:"
echo "  pkg install openssh && passwd && sshd -o ListenAddress=127.0.0.1"
if [ -e "$PREFIX/libexec/netbird/netbird" ]; then
  echo
  echo "The official Go daemon from an earlier version is no longer used. To remove it:"
  echo "  rm -r $PREFIX/libexec/netbird"
fi
