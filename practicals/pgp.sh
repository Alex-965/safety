#!/usr/bin/env bash
# Run only on a fresh Ubuntu hosted runner. Two OS users, two independent keyrings.
set -euo pipefail
out="$PWD/evidence/7"
mkdir -p "$out"
test "${GITHUB_ACTIONS:-}" = true
shared=/tmp/lab7-exchange
sudo install -d -m 1777 "$shared"
for account in kobzei reviewer; do
  sudo useradd --create-home --shell /bin/bash "$account"
done
helper=$(mktemp /tmp/lab7-step.XXXXXX)
cat > "$helper" <<'STEPS'
#!/usr/bin/env bash
set -euo pipefail
cd "$HOME"
umask 077
S=/tmp/lab7-exchange
# The passphrase is supplied privately on descriptor 3. No secret leaves the VM.
key() { command gpg --batch --yes --pinentry-mode loopback --passphrase-fd 3 "$@" 3<"$HOME/.lab7-pass"; }
echo "[$(id -un) | $PWD]"
case "$1" in
  create)
    openssl rand -base64 32 > .lab7-pass
    uid="$USER <$USER@example.test>"
    set -x
    id
    gpgconf --list-dirs homedir
    key --quick-generate-key "$uid" ed25519 cert,sign 1m
    key --quick-add-key "$(gpg --with-colons -K | awk -F: '$1=="fpr"{print $10;exit}')" cv25519 encrypt 1m
    gpg --list-secret-keys --keyid-format long
    ;;
  export)
    set -x
    gpg --armor --export kobzei@example.test > "$S/kobzei.asc"
    chmod 644 "$S/kobzei.asc"
    gpg --show-keys --fingerprint "$S/kobzei.asc"
    ;;
  certify)
    expected=$(cat "$S/fingerprint")
    set -x
    gpg --import "$S/kobzei.asc"
    actual=$(gpg --with-colons --fingerprint kobzei@example.test | awk -F: '$1=="fpr"{print $10;exit}')
    test "$actual" = "$expected"
    key --quick-sign-key "$expected"
    gpg --check-sigs kobzei@example.test
    ;;
  encrypt)
    set -x
    printf 'Lab 7 | Kobzei | confidential message from reviewer.\n' > note.txt
    gpg --batch --yes --recipient kobzei@example.test --output "$S/note.gpg" --encrypt note.txt
    chmod 644 "$S/note.gpg"
    sha256sum note.txt
    ;;
  decrypt)
    set -x
    key --output recovered.txt --decrypt "$S/note.gpg"
    cat recovered.txt
    sha256sum recovered.txt
    ;;
  symmetric)
    openssl rand -base64 32 > .lab7-symmetric
    set -x
    gpg --batch --pinentry-mode loopback --passphrase-fd 3 --cipher-algo AES256 --output sym.gpg --symmetric recovered.txt 3<.lab7-symmetric
    gpg --batch --pinentry-mode loopback --passphrase-fd 3 --output sym.txt --decrypt sym.gpg 3<.lab7-symmetric
    cmp recovered.txt sym.txt
    sha256sum recovered.txt sym.txt
    ;;
  sign)
    set -x
    cp recovered.txt "$S/signed.txt"
    key --armor --detach-sign --output "$S/signed.asc" "$S/signed.txt"
    chmod 644 "$S/signed.txt" "$S/signed.asc"
    ;;
  verify)
    set -x
    gpg --verify "$S/signed.asc" "$S/signed.txt"
    ;;
  revoke)
    fpr=$(cat "$S/fingerprint")
    set -x
    sed 's/^:-----BEGIN/-----BEGIN/' ".gnupg/openpgp-revocs.d/$fpr.rev" | gpg --import
    gpg --list-keys "$fpr"
    gpg --armor --export "$fpr" > "$S/revoked.asc"
    chmod 644 "$S/revoked.asc"
    ;;
  confirm)
    set -x
    gpg --import "$S/revoked.asc"
    gpg --list-keys kobzei@example.test
    gpg --with-colons --list-keys kobzei@example.test | grep '^pub:r:'
    ;;
esac
STEPS
chmod 755 "$helper"
step() { sudo -iu "$1" "$helper" "$2" 2>&1 | tee "$out/$3.txt"; }
step kobzei create 01-kobzei
step reviewer create 02-reviewer
step kobzei export 03-export
sudo -iu kobzei gpg --with-colons --fingerprint kobzei@example.test | awk -F: '$1=="fpr"{print $10;exit}' > "$shared/fingerprint"
step reviewer certify 04-certify
step reviewer encrypt 05-encrypt
step kobzei decrypt 06-decrypt
sudo -u reviewer cat /home/reviewer/note.txt | sudo -u kobzei cmp - /home/kobzei/recovered.txt
step kobzei symmetric 07-symmetric
step kobzei sign 08-sign
step reviewer verify 09-verify
step kobzei revoke 10-revoke
step reviewer confirm 11-confirm
cp "$shared"/{fingerprint,kobzei.asc,note.gpg,signed.asc,signed.txt,revoked.asc} "$out/"

