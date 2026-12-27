#!/bin/sh
# Portable, project-local installer. No shell profile or system Python changes.
set -eu
umask 077

usage() {
    cat <<'TEXT'
Kullanım: ./install.sh [--dev] [--demo] [--verbose] [--no-system] [--no-link | --link-only]
  --verbose    Kurulum ayrıntılarını, yardım metnini ve örnekleri gösterir.
  --dev        Test ve kod kalite araçlarını da kurar.
  --demo       Örnek yedekten HTML, JSON, yönetici PDF'i ve yardım dosyası üretir.
  --no-system  Sistem paket yöneticisini kullanmaz.
  --no-link    ~/.local/bin/forticheck bağlantısını oluşturmaz.
  --link-only  Mevcut kurulumu PATH'e bağlar. Paket indirmez.
  --help       Bu açıklamayı gösterir.

Kurulum için root veya sudo yetkisi gerekir (--no-system ve --link-only dahil).
İsteğe bağlı: FORTICHECK_PYTHON=/yol/python3 FORTICHECK_VENV=/yol/venv ./install.sh
TEXT
}
fail() { printf 'Hata: %s\n' "$*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

verbose=no
dev=no
demo=no
system=yes
link=yes
link_only=no
original_path=$PATH
for flag do
    case "$flag" in
        --verbose|-v) verbose=yes ;;
        --dev) dev=yes ;;
        --demo) demo=yes ;;
        --no-system) system=no ;;
        --no-link) link=no ;;
        --link-only) link_only=yes ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "Bilinmeyen seçenek: $flag" ;;
    esac
done
if [ "$link_only" = yes ] && { [ "$link" = no ] || [ "$dev" = yes ]; }; then
    fail "--link-only ile --no-link veya --dev birlikte kullanılamaz."
fi

# Keep the virtual environment and launcher owned by the invoking user.
installer_uid=$(id -u)
if [ "$installer_uid" != 0 ]; then
    has sudo || fail "sudo bulunamadı. Kurulumu root olarak çalıştırın."
    sudo -v || fail "sudo yetkisi doğrulanamadı. Kurulum için sudo veya root yetkisi gerekli."
fi

unset CDPATH PYTHONHOME PYTHONPATH
root=$(cd "$(dirname "$0")" && pwd -P)
cd "$root"
venv=${FORTICHECK_VENV:-"$root/.venv"}
case "$venv" in /*) ;; *) venv="$root/$venv" ;; esac
[ -f pyproject.toml ] && [ -f forticheck/cli.py ] || fail "Proje dosyaları eksik."
export PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONNOUSERSITE=1 PYTHONUTF8=1

log=$(mktemp "${TMPDIR:-/tmp}/forticheck-install.XXXXXX")
trap 'rm -f "$log"' EXIT
run_step() {
    if [ "$verbose" = yes ]; then
        "$@"
    elif ! "$@" >"$log" 2>&1; then
        cat "$log" >&2
        fail "Kurulum tamamlanamadı. Ayrıntılar için ./install.sh --verbose kullanın."
    fi
}
step() {
    if [ "$verbose" = yes ]; then printf '%s\n' "$1"; fi
}

supported() {
    "$1" -c 'import sys, sqlite3, ssl; sys.exit(sys.version_info < (3,11))' >/dev/null 2>&1
}
find_python() {
    interpreter=
    if [ -n "${FORTICHECK_PYTHON:-}" ]; then
        supported "$FORTICHECK_PYTHON" || fail "FORTICHECK_PYTHON için Python 3.11+ seçin."
        interpreter=$FORTICHECK_PYTHON
        return
    fi
    for candidate in python3 python3.14 python3.13 python3.12 python3.11 python; do
        if supported "$candidate"; then
            interpreter=$candidate
            return
        fi
    done
}
as_admin() (
    umask 022
    if [ "$installer_uid" = 0 ]; then "$@"
    else sudo "$@"
    fi
)
install_prerequisites() {
    [ "$system" = yes ] || fail "Python 3.11+ ve venv veya uv gerekli (--no-system)."
    printf 'Python ortamı eksik. Paket yöneticisiyle önkoşullar kuruluyor...\n'
    if has apt-get; then
        as_admin apt-get update
        as_admin env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 python3-venv ca-certificates
    elif has apk; then
        as_admin apk add --no-cache python3 py3-virtualenv ca-certificates
    elif has zypper; then
        as_admin zypper --non-interactive install python311 python311-pip ca-certificates
    elif has dnf || has microdnf || has yum; then
        for manager in dnf microdnf yum; do
            has "$manager" || continue
            as_admin "$manager" install -y python3 python3-pip ca-certificates
            find_python
            if [ -z "$interpreter" ]; then as_admin "$manager" install -y python3.11 python3.11-pip; fi
            break
        done
    elif has pacman; then
        as_admin pacman -S --needed --noconfirm python python-pip ca-certificates
    elif has xbps-install; then
        as_admin xbps-install -Sy python3 python3-pip ca-certificates
    elif has emerge; then
        as_admin emerge --noreplace dev-lang/python dev-python/virtualenv app-misc/ca-certificates
    else
        fail "Python 3.11+ ve venv ya da uv kurup yeniden çalıştırın. Tanınan bir paket yöneticisi yok."
    fi
}

create_env() {
    if [ -n "$interpreter" ]; then
        if "$interpreter" -c 'import venv, ensurepip' 2>/dev/null; then
            "$interpreter" -m venv "$venv" && return 0
        fi
        if "$interpreter" -c 'import virtualenv' 2>/dev/null; then
            "$interpreter" -m virtualenv --no-download "$venv" && return 0
        fi
    fi
    if has uv; then
        uv venv --seed --python "${interpreter:-3.12}" "$venv" && return 0
    fi
    return 1
}

if [ "$verbose" = no ]; then printf 'FortiCheck hazırlanıyor...\n'; fi
step '[1/4] Python ve sanal ortam denetleniyor...'
if [ ! -f "$venv/pyvenv.cfg" ]; then
    [ "$link_only" = no ] || fail "Sanal ortam bulunamadı. Önce ./install.sh çalıştırın."
    if [ -e "$venv" ]; then
        [ -d "$venv" ] && [ -z "$(ls -A "$venv")" ] || fail "Hedef bir sanal ortam değil: $venv"
    fi
    find_python
    if ! create_env; then
        install_prerequisites
        find_python
        if [ -z "$interpreter" ] && ! has uv; then
            # An older distribution Python can host uv without touching site-packages.
            tools="$root/.forticheck-tools"
            python3 -m venv "$tools" || fail "Dağıtımın Python sürümü eski. Python 3.11+ veya uv kurun."
            "$tools/bin/python" -m pip install uv
            PATH="$tools/bin:$PATH"
        fi
        create_env || fail "Sanal ortam oluşturulamadı. Python 3.11+ ve venv ya da uv gerekli."
    fi
fi

python_bin="$venv/bin/python"
cli="$venv/bin/forticheck"
supported "$python_bin" || fail "Sanal ortam Python 3.11+ gerektiriyor. FORTICHECK_VENV ile yeni bir yol seçin."
"$python_bin" -c 'import sys; sys.exit(sys.prefix == sys.base_prefix)' || fail "Yalıtılmış ortam doğrulanamadı."
export VIRTUAL_ENV="$venv" PATH="$venv/bin:$PATH"
if [ "$link_only" = yes ]; then
    step '[2/4] Mevcut kurulum kullanılıyor...'
    [ -x "$cli" ] || fail "FortiCheck bulunamadı. Önce ./install.sh çalıştırın."
else
    step '[2/4] FortiCheck ve bağımlılıkları kuruluyor...'
    "$python_bin" -m pip --version >/dev/null 2>&1 || "$python_bin" -m ensurepip --upgrade
    package=.
    if [ "$dev" = yes ]; then package='.[dev]'; fi
    run_step "$python_bin" -m pip install --editable "$package"
fi

step '[3/4] Paketler ve komut satırı doğrulanıyor...'
if [ "$link_only" = no ]; then run_step "$python_bin" -m pip check; fi
run_step "$cli" --version
if [ "$verbose" = yes ]; then
    "$cli" --help
    "$cli" manage --help
fi

step '[4/4] Terminal komutu denetleniyor...'
"$python_bin" - "$cli" "$root" "$original_path" "$link" "$verbose" <<'PY'
import os
from pathlib import Path
from shlex import quote
from shutil import which
from sys import argv

_, executable, root, original_path, link, verbose = argv
cli = Path(executable)
user_bin = Path.home() / ".local" / "bin"
target = user_bin / "forticheck"
if link == "yes":
    try:
        user_bin.mkdir(parents=True, exist_ok=True)
        target.symlink_to(cli)
        if verbose == "yes":
            print("Komut bağlantısı oluşturuldu:", target)
    except FileExistsError:
        if os.path.realpath(target) != os.path.realpath(cli):
            print("Mevcut dosya veya bağlantı korundu:", target)
    except OSError as exc:
        print("Komut bağlantısı oluşturulamadı:", exc)

# The installer prepends the venv to its own PATH. Check the calling shell's
# original search path so the instructions also work after this script exits.
found = which("forticheck", path=original_path)
if found and os.path.realpath(found) == os.path.realpath(cli):
    print("Kurulum tamamlandı. Terminal komutu hazır." + (f" {found}" if verbose == "yes" else ""))
else:
    directory = cli.parent
    if link == "yes" and os.path.realpath(target) == os.path.realpath(cli):
        directory = user_bin
    print("Kurulum tamamlandı. Bu terminalde önce şu komutu çalıştırın:")
    print(f'  export PATH={quote(str(directory))}:"$PATH"')
if verbose == "yes":
    print("Doğrudan kullanım:\n ", quote(str(cli)), "--help")
    print("Web paneli için proje dizinine geçin:\n  cd", quote(root))
PY
printf 'Web paneli: forticheck serve  |   Yardım: forticheck --help\n'
if [ "$verbose" = yes ]; then
    cat <<'TEXT'
İlk açılışta admin parolası terminalde bir kez gösterilir.
Tarayıcı açmadan başlatmak için:
  forticheck serve
Yalnızca hesap oluşturmak veya parolayı sıfırlamak için:
  forticheck account --name admin
Diğer örnekler:
  forticheck manage -c sample_fortigate_all_findings.conf -f both -o rapor.html --executive-pdf yonetici.pdf
  forticheck diff --before eski.conf --after yeni.conf -o fark.json
  forticheck analyze --help
  forticheck rules --help
  forticheck diff --help
  forticheck --help > forticheck-help.txt
  forticheck manage --help >> forticheck-help.txt
TEXT
fi

if [ "$demo" = yes ]; then
    out=$(mktemp -d "$root/forticheck-demo.XXXXXX")
    {
        "$cli" --help
        for subcommand in manage analyze rules diff account serve run-due import-reports; do "$cli" "$subcommand" --help; done
    } > "$out/forticheck-help.txt"
    run_step "$cli" manage --no-portal -c sample_fortigate_all_findings.conf -f both -o "$out/report.html" --executive-pdf "$out/summary.pdf"
    printf 'Örnek raporlar ve yardım çıktısı: %s\n' "$out"
fi
