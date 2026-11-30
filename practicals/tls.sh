#!/usr/bin/env bash
set -euo pipefail
out="$PWD/evidence/8";mkdir -p "$out"
work=$(mktemp -d); chmod 755 "$work"
mkdir -p "$work"/{conf,html,logs,ca}
chmod 700 "$work/ca"
cp practicals/nginx.conf "$work/conf/"
browser="$PWD/practicals/browser.py"
cd "$work"
umask 077
openssl rand -base64 32 > ca/pass
(
  set -x
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -aes-256-cbc -pass file:ca/pass -out ca/root.key 2>/dev/null
  openssl req -x509 -new -sha256 -days 30 -key ca/root.key -passin file:ca/pass -out ca/root.crt -subj '/CN=Kobzei Lab 8 Root CA' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign'
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out conf/server.key 2>/dev/null
  openssl req -new -sha256 -key conf/server.key -subj '/CN=lab8.test' -addext 'subjectAltName=DNS:lab8.test' -out server.csr
  openssl req -in server.csr -verify -noout
) 2>&1 | tee "$out/01-pki.txt"
cat > server.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:lab8.test
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EXT
(
  set -x
  openssl x509 -req -in server.csr -CA ca/root.crt -CAkey ca/root.key -passin file:ca/pass -CAcreateserial -days 7 -sha256 -extfile server.ext -out conf/server.crt
  openssl verify -CAfile ca/root.crt -purpose sslserver -verify_hostname lab8.test conf/server.crt
  openssl x509 -in conf/server.crt -noout -subject -issuer -dates -ext subjectAltName
) 2>&1 | tee "$out/02-sign.txt"
cp ca/root.crt "$out/root.crt"; cp conf/server.crt server.csr server.ext "$out/"
cp conf/nginx.conf "$out/"
cat > html/index.html <<'HTML'
<!doctype html><html lang="uk"><meta charset="utf-8"><title>ЛР 8 · HTTPS</title>
<style>body{font:22px system-ui;max-width:820px;margin:10vh auto;color:#172d41}h1{font-size:38px}p{line-height:1.55}</style>
<h1>Лабораторна робота № 8</h1><p>Олександр Кобзей · ІПЗ-41</p><p>Контрольна сторінка вебсервера Nginx<br>Тестовий домен <b>lab8.test</b></p></html>
HTML
chmod 644 html/index.html
printf '127.0.0.1 lab8.test\n' | sudo tee -a /etc/hosts >/dev/null
sudo nginx -p "$work/" -c conf/nginx.conf -t
sudo nginx -p "$work/" -c conf/nginx.conf
trap 'sudo nginx -p "$work/" -c conf/nginx.conf -s stop' EXIT
(
  set -x
  curl --noproxy '*' -sSI 'http://lab8.test/?check=1'
  curl --noproxy '*' --cacert ca/root.crt -fsSI https://lab8.test/
  if curl --noproxy '*' -sS -o /dev/null https://lab8.test/; then exit 1; else test "$?" -eq 60; fi
  for flag in -tls1_2 -tls1_3; do
    openssl s_client "$flag" -brief -connect 127.0.0.1:443 -servername lab8.test -verify_hostname lab8.test -CAfile ca/root.crt -verify_return_error </dev/null
  done
  if openssl s_client -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0' -connect 127.0.0.1:443 -servername lab8.test </dev/null > tls11.txt 2>&1; then exit 1; fi
  grep -i 'protocol version' tls11.txt
) 2>&1 | tee "$out/03-check.txt"
test "$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}:%{redirect_url}' 'http://lab8.test/?check=1')" = '301:https://lab8.test/?check=1'
curl --noproxy '*' -sSI --cacert ca/root.crt https://lab8.test/ | grep -iq '^Strict-Transport-Security: max-age=31536000'
export HOME="$work/browser-home"; mkdir -p "$HOME"
for db in "$HOME/.pki/nssdb" "$HOME/.local/share/pki/nssdb"; do
  mkdir -p "$db"; certutil -N -d "sql:$db" --empty-password
  certutil -A -d "sql:$db" -n 'Kobzei Lab 8 Root CA' -t 'C,,' -i ca/root.crt
  certutil -L -d "sql:$db"
done
python "$browser" "$out"

