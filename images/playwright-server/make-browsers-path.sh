#!/bin/sh
set -eu

src=${1:?usage: make-browsers-path.sh <browsers-dir> <target-dir>}
dst=${2:?usage: make-browsers-path.sh <browsers-dir> <target-dir>}
port=6000

if [ ! -d "$src" ]; then
  echo "make-browsers-path: $src is not a directory" >&2
  exit 1
fi

mkdir -p "$dst"

safe_path() {
  case "$1" in
    '' | *[!A-Za-z0-9._/-]*)
      echo "make-browsers-path: refusing a path outside [A-Za-z0-9._/-]: $1" >&2
      exit 1
      ;;
  esac
}

write_wrapper() {
  real=$1
  target=$2
  safe_path "$real"
  printf "#!/bin/sh\nexec '%s' \"\$@\" --remote-debugging-port=%s\n" "$real" "$port" > "$target"
  chmod 0755 "$target"
}

mirror_chromium() {
  dir=$1
  name=$(basename "$dir")
  mkdir -p "$dst/$name"
  (cd "$dir" && find . -type d) | while IFS= read -r d; do
    mkdir -p "$dst/$name/$d"
  done
  (cd "$dir" && find . ! -type d) | while IFS= read -r f; do
    f=${f#./}
    base=$(basename "$f")
    case "$base" in
      chrome | chrome-headless-shell | headless_shell)
        write_wrapper "$dir/$f" "$dst/$name/$f"
        ;;
      *)
        ln -s "$dir/$f" "$dst/$name/$f"
        ;;
    esac
  done
}

for entry in "$src"/*; do
  [ -e "$entry" ] || continue
  name=$(basename "$entry")
  case "$name" in
    chromium-* | chromium_headless_shell-*)
      mirror_chromium "$entry"
      ;;
    *)
      ln -s "$entry" "$dst/$name"
      ;;
  esac
done
