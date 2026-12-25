# Terminal demo shown at the top of README.md.
#
# Regenerate from the repository root (needs Docker and https://github.com/charmbracelet/vhs):
#   vhs images/demo.tape
#
# Every frame is real output from the published container image, run against
# a temporary copy of the bundled examples. Do not edit the GIF by hand.

Output images/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1200
Set Height 760
Set Padding 20
Set TypingSpeed 35ms
Set WaitTimeout 180s
Set WaitPattern /^\$$/

Hide
Type `export PS1='$ ' D="$(mktemp -d)" && cp -R examples/dockerfile "$D" && cd "$D" && docker pull -q ghcr.io/owasp/docksec:latest >/dev/null && alias docksec='docker run --rm -t -v "$PWD":/work -w /work ghcr.io/owasp/docksec:latest' && clear`
Enter
Wait
Show

Type "docksec --version"
Sleep 300ms
Enter
Wait
Sleep 1.5s

Type "docksec dockerfile/Dockerfile.node-insecure --scan-only"
Sleep 300ms
Enter
Wait
Sleep 6s

Hide
Type "clear"
Enter
Show

Type "docksec dockerfile/Dockerfile.node-insecure --scan-only --fix --dry-run"
Sleep 300ms
Enter
Wait
Sleep 6s
