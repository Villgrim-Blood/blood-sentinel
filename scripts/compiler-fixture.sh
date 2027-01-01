#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
base="$PWD"
compiler="${BLOOD_BIN:-$base/.toolchains/0.0.30/blood}"
compiler=$(realpath "$compiler")
profile=$("$compiler" --version | awk '{print $2}')
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/lib/pkg/mod/src" "$tmp/app/src"
cat > "$tmp/lib/pkg/mod/package.blood" <<'END'
Package {
 name:"fixture_lib"
 version:"0.1.0"
 caps:[]
 test_caps:[]
}
END
cat > "$tmp/lib/pkg/mod/src/lib.blood" <<'END'
namespace fixture_lib
pub fn example() -> u8 { 1 }
END
(cd "$tmp/lib"; git init -q; git -c user.name=Fixture -c user.email=fixture@example.invalid add .; git -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm 'local fixture'; git tag v0.1.0)
cat > "$tmp/app/package.blood" <<END
Package {
 name:"fixture_app"
 entry:"fixture_app.main"
 caps:[]
 test_caps:[]
 deps:[Dep { name:"fixture_lib", source:.Git { url:"file://$tmp/lib", tag:"v0.1.0", path:"pkg/mod" }}]
}
END
cat > "$tmp/app/src/app.blood" <<'END'
namespace fixture_app
pub fn main() -> u8 { 0 }
END
(cd "$tmp/app"; "$compiler" pkg lock; "$compiler" check)
node "$base/src/cli.mjs" inspect "$tmp/app" --profile "$profile" --json > "$tmp/snapshot.json"
node -e 'const s=JSON.parse(require("fs").readFileSync(process.argv[1])); if(!s.facts.some(f=>f.kind==="commit")||!s.facts.some(f=>f.kind==="hash"))process.exit(2); console.log("Compiler-produced local Git lock accepted:",s.profile)' "$tmp/snapshot.json"
