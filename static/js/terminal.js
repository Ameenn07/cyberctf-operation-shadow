/* Shared xterm.js + Socket.IO terminal for binary challenges */

function initTerminal(challengeId) {
  const term = new Terminal({
    theme: { background: "#0d1117", foreground: "#e6edf3", cursor: "#58a6ff" },
    fontSize: 14,
    fontFamily: '"Cascadia Code", "Fira Code", monospace',
    cursorBlink: true,
    scrollback: 1000,
    cols: 100,
    rows: 24,
  });

  const fitAddon = new FitAddon.FitAddon();
  term.loadAddon(fitAddon);
  term.open(document.getElementById("terminal"));
  fitAddon.fit();

  const socket = io({ transports: ['websocket'] });
  let connected = false;

  function connectTerminal() {
    if (connected) return;
    connected = true;
    document.getElementById("connect-btn").disabled = true;
    document.getElementById("connect-btn").textContent = "Connected";
    term.writeln("\x1b[33m[*] Connecting to challenge server...\x1b[0m");
    socket.emit("start_terminal", { challenge: challengeId });
  }

  // Expose to inline onclick
  window.connectTerminal = connectTerminal;

  socket.on("output", (data) => {
    term.write(data.data);
  });

  socket.on("terminal_closed", () => {
    term.writeln("\r\n\x1b[31m[!] Program exited. Refresh to reconnect.\x1b[0m");
    connected = false;
    document.getElementById("connect-btn").disabled = false;
    document.getElementById("connect-btn").textContent = "Reconnect";
  });

  // Send keypresses to the PTY
  term.onData((data) => {
    socket.emit("terminal_input", { data });
  });

  window.addEventListener("resize", () => fitAddon.fit());
}
