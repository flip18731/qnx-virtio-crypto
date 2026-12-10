# Source me. Sets up the QNX SDP 8.0 toolchain and the target connection.
# Every value can be overridden from the environment:
#   QNX_SDP        SDP install dir                  (default: ~/qnx800)
#   QNX_SSH_HOST   target address                   (default: 127.0.0.1, QEMU user-net forward)
#   QNX_SSH_PORT   target ssh port                  (default: 2222)
#   QNX_SSH_KEY    private key in the image         (default: ~/.ssh/id_ed25519)
#   TARGET_DIR     where binaries go on the target  (default: /tmp/vc)
QNX_SDP=${QNX_SDP:-$HOME/qnx800}
QNX_SSH_HOST=${QNX_SSH_HOST:-127.0.0.1}
QNX_SSH_PORT=${QNX_SSH_PORT:-2222}
QNX_SSH_KEY=${QNX_SSH_KEY:-$HOME/.ssh/id_ed25519}
TARGET_DIR=${TARGET_DIR:-/tmp/vc}

if ! command -v qcc >/dev/null 2>&1; then
    case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        # Git Bash on Windows: qnxsdp-env.sh assumes a Linux host, set the variables directly
        _sdp=$(cygpath -m "$QNX_SDP")
        export QNX_TARGET=$_sdp/target/qnx
        export QNX_HOST=$_sdp/host/win64/x86_64
        export QNX_CONFIGURATION=${QNX_CONFIGURATION:-$(cygpath -m "$HOME")/.qnx}
        export QNX_CONFIGURATION_EXCLUSIVE=$QNX_CONFIGURATION
        # appended, not prepended: the SDP ships Cygwin builds of grep, sed, ... that
        # must not shadow Git Bash's own tools (qcc and make exist only in the SDP)
        export PATH=$PATH:$(cygpath -u "$QNX_HOST")/usr/bin:$(cygpath -u "$_sdp")/host/common/bin
        ;;
    *)
        . "$QNX_SDP/qnxsdp-env.sh" >/dev/null
        ;;
    esac
fi

# Git for Windows' ssh is used on purpose: the Windows-on-ARM OpenSSH build
# fails with "Corrupted MAC" against the QNX sshd (aes-ctr only).
_ssh=ssh; [ -x /usr/bin/ssh ] && _ssh=/usr/bin/ssh
_scp=scp; [ -x /usr/bin/scp ] && _scp=/usr/bin/scp
_sshopts=(-i "$QNX_SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=30)
qssh() { "$_ssh" -p "$QNX_SSH_PORT" "${_sshopts[@]}" "root@$QNX_SSH_HOST" "$@"; }
qscp() { "$_scp" -P "$QNX_SSH_PORT" "${_sshopts[@]}" "$@"; }
