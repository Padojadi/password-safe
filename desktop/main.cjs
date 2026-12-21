const { app, BrowserWindow, session } = require("electron");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");

const PORT = Number(process.env.PASSWORD_SAFE_PORT || 8787);
const ROOT = path.resolve(__dirname, "..");
const DATA_DIR =
  process.env.PASSWORD_SAFE_DATA ||
  path.join(app.getPath("home"), ".password-safe");

let backend;

function waitForServer() {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const tick = () => {
      const req = http.get(`http://127.0.0.1:${PORT}/api/health`, (res) => {
        res.resume();
        if (res.statusCode === 200) resolve();
        else retry();
      });
      req.on("error", retry);
    };
    const retry = () => {
      if (Date.now() - started > 20000) reject(new Error("Le coffre local ne démarre pas"));
      else setTimeout(tick, 200);
    };
    tick();
  });
}

function startBackend() {
  fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  backend = spawn(process.execPath.includes("electron") ? "node" : process.execPath, ["src/index.js"], {
    cwd: path.join(ROOT, "backend"),
    env: {
      ...process.env,
      PORT: String(PORT),
      HOST: "127.0.0.1",
      PASSWORD_SAFE_DATA: DATA_DIR,
    },
    stdio: "inherit",
  });
}

function createWindow() {
  const win = new BrowserWindow({
    width: 1280,
    height: 860,
    minWidth: 960,
    minHeight: 680,
    title: "password-safe",
    autoHideMenuBar: true,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
    },
  });
  win.loadURL(`http://127.0.0.1:${PORT}`);
}

function serverAlreadyUp() {
  return new Promise((resolve) => {
    const req = http.get(`http://127.0.0.1:${PORT}/api/health`, (res) => {
      res.resume();
      resolve(res.statusCode === 200);
    });
    req.on("error", () => resolve(false));
  });
}

app.whenReady().then(async () => {
  session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  if (!(await serverAlreadyUp())) startBackend();
  await waitForServer();
  createWindow();
});

app.on("window-all-closed", () => {
  if (backend) backend.kill("SIGTERM");
  app.quit();
});
