# wagyu README demo. Render from scanner/ with:  vhs assets/demo.tape
Output assets/demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 1900
Set Height 840
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Set WindowBar Colorful

# Start the lab off camera, with a short prompt and a short base URL.
Hide
Type "export PS1='$ ' B=http://127.0.0.1:8765/lab PATH=$PWD/bin:$PATH"
Enter
Type "wagyu-lab >/dev/null 2>&1 & until curl -s -o /dev/null $B/secure/mcp; do sleep 0.3; done; clear"
Enter
Sleep 4s
Show

Sleep 500ms
Type "wagyu active http://127.0.0.1:8765/lab/scope-echo/token --key .lab/platform.pem --audience http://127.0.0.1:8765/lab/scope-echo --only C11"
Sleep 500ms
Enter
Sleep 6s

# Clear off camera so the second scan starts at the top.
Hide
Type "clear"
Enter
Sleep 300ms
Show

Sleep 300ms
Type "wagyu passive http://127.0.0.1:8765/lab/weak-metadata/mcp --allow-private --no-banner | grep -E 'FAIL|summary'"
Sleep 500ms
Enter
Sleep 5s

# Stop the lab off camera.
Hide
Type "kill %1"
Enter
Sleep 500ms
