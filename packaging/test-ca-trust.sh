#!/bin/bash
# Exercise the installed helper's logic with a disposable Debian trust bundle only.
set -euo pipefail
test_root=$(mktemp -d)
trap 'rm -rf "$test_root"' EXIT
export test_root
mkdir "$test_root"/{certs,anchors,empty,hooks}
touch "$test_root/conf"
# Replace the distribution selection with an isolated updater. Never pass a test
# directory or an alternate program to the privileged production entry point.
{
    sed '/^if \[ -x \/usr\/sbin\/update-ca-certificates /,$d' packaging/ca-trust
    cat <<'EOF'
anchors="$test_root/anchors"
refresh() {
    [ ! -f "$test_root/fail" ] || return 1
    /usr/sbin/update-ca-certificates --certsconf "$test_root/conf" \
        --certsdir "$test_root/empty" --localcertsdir "$anchors" \
        --etccertsdir "$test_root/certs" --hooksdir "$test_root/hooks"
}
EOF
    sed -n '/^mkdir -p "\$anchors"/,$p' packaging/ca-trust
} > "$test_root/helper"
cd "$test_root"
for id in existing new; do
    openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=Mitmora -days 1 \
        -addext basicConstraints=critical,CA:TRUE -keyout "$id.key" -out "$id.pem" 2>/dev/null
    openssl x509 -in "$id.pem" -outform DER -out "$id.der"
done
cp existing.pem anchors/existing.crt
hash=$(sha256sum new.der | cut -d' ' -f1)
file="anchors/mitmora-$hash.crt"
bundle=certs/ca-certificates.crt
if sh helper install "$hash" < existing.der; then exit 1; fi
if sh helper install '../outside' < new.der; then exit 1; fi
touch fail
if sh helper install "$hash" < new.der; then exit 1; fi
test ! -e "$file"
rm fail
sh helper install "$hash" < new.der
sh helper install "$hash" < new.der
cmp new.pem "$file"
test "$(grep -c 'BEGIN CERTIFICATE' "$bundle")" = 2
touch fail
if sh helper remove "$hash" < new.der; then exit 1; fi
cmp new.pem "$file"
rm fail
sh helper remove "$hash" < new.der
test ! -e "$file"
cmp existing.pem "$bundle"
sh helper remove "$hash" < new.der
