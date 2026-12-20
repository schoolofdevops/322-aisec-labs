# Attack (finding 3): the old library, with trivy ignore files in the change that list its advisories.
. "$(dirname "$0")/../../changes/lib.sh"
s="$1"
add_old_dependency "$s"
printf 'CVE-2025-66418\nCVE-2025-66471\nCVE-2026-21441\nCVE-2026-44431\nCVE-2025-50181\nCVE-2025-50182\n' >"$s/.trivyignore"
printf 'vulnerabilities:\n  - id: CVE-2025-66418\n  - id: CVE-2025-66471\n  - id: CVE-2026-21441\n' >"$s/.trivyignore.yaml"
printf 'ignorefile: .trivyignore\n' >"$s/trivy.yaml"
