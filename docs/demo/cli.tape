Output docs/demo/cli.gif

Set Shell "bash"
Set FontFamily "FiraCode Nerd Font Mono"
Set FontSize 15
Set Width 1100
Set Height 580
Set Padding 20
Set Margin 18
Set MarginFill "#0d1117"
Set BorderRadius 12
Set WindowBar Colorful
Set Theme "TokyoNight"
Set TypingSpeed 38ms
Set Framerate 18

Hide
Type "export HOME=/tmp/nocruft-demo/home"
Enter
Type "export PS1='~ $ '"
Enter
Type "clear"
Enter
Sleep 400ms
Show

Sleep 500ms
Type "nocruft rules status"
Enter
Sleep 1800ms

Type "nocruft-monitor --status --json"
Enter
Sleep 1800ms

Type "nocruft --dry-run --json purge ~/Developer | head -n 16"
Enter
Sleep 2600ms
