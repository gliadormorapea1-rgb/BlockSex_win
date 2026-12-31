const { app, BrowserWindow, shell, ipcMain } = require("electron");
const path = require("node:path");
const net = require("node:net");

app.setAppUserModelId("com.hisnwindows.desktop");

const PIPE_PATH = "\\\\.\\pipe\\HisnWindows.Control";
const RETRYABLE_PIPE_ERRORS = new Set(["ENOENT", "ECONNREFUSED", "ECONNRESET", "EPIPE", "EBUSY", "EAGAIN"]);

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function sendPipeRequest(payload) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(PIPE_PATH);
    let response = "";
    let settled = false;
    let connected = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (error) reject(error);
      else resolve(value);
    };

    socket.setTimeout(10000);
    socket.once("connect", () => {
      connected = true;
      socket.write(JSON.stringify(payload) + "\n", (error) => {
        if (error) {
          error.connected = connected;
          finish(error);
        }
      });
    });
    socket.on("data", (chunk) => {
      response += chunk.toString("utf8");
      if (Buffer.byteLength(response, "utf8") > 16384) {
        return finish(new Error("استجابة محرك الحماية أكبر من الحد المسموح."));
      }
      const newline = response.indexOf("\n");
      if (newline >= 0) {
        try {
          finish(null, JSON.parse(response.slice(0, newline)));
        } catch {
          finish(new Error("استجابة غير مفهومة من محرك الحماية."));
        }
      }
    });
    socket.once("timeout", () => finish(Object.assign(
      new Error("انتهت مهلة انتظار رد محرك الحماية."),
      { code: "ETIMEDOUT", connected }
    )));
    socket.once("error", (error) => {
      error.connected = connected;
      finish(error);
    });
    socket.once("end", () => {
      if (!settled) finish(new Error("أغلق محرك الحماية الاتصال دون استجابة."));
    });
  });
}

async function callProtectionEngine(payload) {
  if (process.platform !== "win32") {
    throw new Error("محرك الحماية متاح داخل Windows فقط.");
  }

  const delays = [150, 300, 600, 1000, 1500, 2000, 2000];
  let lastError;
  for (let attempt = 0; attempt <= delays.length; attempt += 1) {
    try {
      return await sendPipeRequest(payload);
    } catch (error) {
      lastError = error;
      const retryable = !error.connected && RETRYABLE_PIPE_ERRORS.has(error.code);
      if (!retryable || attempt === delays.length) break;
      await sleep(delays[attempt]);
    }
  }

  if (lastError?.code === "ENOENT" || lastError?.code === "ECONNREFUSED") {
    throw new Error("خدمة الحماية لا تستقبل الاتصالات حاليًا. جارٍ إعادة المحاولة تلقائيًا عند الطلب التالي.");
  }
  throw new Error(lastError?.message || "تعذر الاتصال بمحرك الحماية.");
}

ipcMain.handle("hisn-engine:status", async () => {
  try { return await callProtectionEngine({ command: "status" }); }
  catch (error) { return { ok: false, service: "unavailable", error: error.message }; }
});

ipcMain.handle("hisn-engine:set-password", async (_event, password) => {
  if (typeof password !== "string" || password.length > 256) return { ok: false, error: "كلمة المرور غير صالحة." };
  try { return await callProtectionEngine({ command: "setPassword", password }); }
  catch (error) { return { ok: false, error: error.message }; }
});

ipcMain.handle("hisn-engine:verify-password", async (_event, password) => {
  if (typeof password !== "string" || password.length > 256) return { ok: false, valid: false, error: "كلمة المرور غير صالحة." };
  try { return await callProtectionEngine({ command: "verifyPassword", password }); }
  catch (error) { return { ok: false, valid: false, error: error.message }; }
});

ipcMain.handle("hisn-engine:change-password", async (_event, currentPassword, newPassword) => {
  if (typeof currentPassword !== "string" || typeof newPassword !== "string" ||
      currentPassword.length > 256 || newPassword.length > 256) {
    return { ok: false, error: "بيانات كلمة المرور غير صالحة." };
  }
  try { return await callProtectionEngine({ command: "changePassword", currentPassword, newPassword }); }
  catch (error) { return { ok: false, error: error.message }; }
});

ipcMain.handle("hisn-engine:refresh-session", async (_event, sessionToken) => {
  if (typeof sessionToken !== "string") return { ok: false, error: "جلسة المشرف غير صالحة." };
  try { return await callProtectionEngine({ command: "refreshSession", sessionToken }); }
  catch (error) { return { ok: false, error: error.message }; }
});

ipcMain.handle("hisn-engine:apply-policy", async (_event, policy, sessionToken) => {
  if (!policy || typeof policy !== "object" || typeof sessionToken !== "string") return { ok: false, error: "بيانات السياسة غير صالحة." };
  if (!Array.isArray(policy.sites) || !Array.isArray(policy.apps) || !policy.vpn || typeof policy.vpn !== "object") {
    return { ok: false, error: "مكونات سياسة الحماية غير مكتملة." };
  }
  const payload = {
    command: "applyPolicy",
    sites: policy.sites,
    apps: policy.apps,
    vpn: policy.vpn,
    allowlistMode: Boolean(policy.allowlistMode),
    allowlistDomains: Array.isArray(policy.allowlistDomains) ? policy.allowlistDomains : [],
    tempExceptions: Array.isArray(policy.tempExceptions) ? policy.tempExceptions : [],
    schedules: Array.isArray(policy.schedules) ? policy.schedules : [],
    sessionToken
  };
  if (Buffer.byteLength(JSON.stringify(payload), "utf8") > 1024 * 1024) {
    return { ok: false, error: "حجم سياسة الحماية يتجاوز الحد المسموح." };
  }
  try { return await callProtectionEngine(payload); }
  catch (error) { return { ok: false, error: error.message }; }
});

ipcMain.handle("hisn-engine:block-ip", async (_event, ip, password, sessionToken) => {
  if (typeof ip !== "string" || ip.length > 64) return { ok: false, error: "عنوان IP غير صالح." };
  try { return await callProtectionEngine({ command: "blockIp", ip, password, sessionToken }); }
  catch (error) { return { ok: false, error: error.message }; }
});

ipcMain.handle("hisn-engine:unblock-ip", async (_event, ip, password, sessionToken) => {
  if (typeof ip !== "string" || ip.length > 64) return { ok: false, error: "عنوان IP غير صالح." };
  try { return await callProtectionEngine({ command: "unblockIp", ip, password, sessionToken }); }
  catch (error) { return { ok: false, error: error.message }; }
});

function createWindow() {
  const win = new BrowserWindow({
    width: 1440,
    height: 920,
    minWidth: 980,
    minHeight: 680,
    show: false,
    autoHideMenuBar: true,
    backgroundColor: "#0B111B",
    webPreferences: {
      preload: path.join(__dirname, "electron-preload.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  });

  win.once("ready-to-show", () => win.show());
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith("https://") || url.startsWith("http://")) shell.openExternal(url);
    return { action: "deny" };
  });
  win.loadFile(path.join(__dirname, "dist", "index.html"));
}

app.whenReady().then(() => {
  createWindow();
  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});
