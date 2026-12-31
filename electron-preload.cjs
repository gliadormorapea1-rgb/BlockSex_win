const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("hisnEngine", Object.freeze({
  getStatus: () => ipcRenderer.invoke("hisn-engine:status"),
  setPassword: (password) => ipcRenderer.invoke("hisn-engine:set-password", password),
  verifyPassword: (password) => ipcRenderer.invoke("hisn-engine:verify-password", password),
  blockIp: (ip, password) => ipcRenderer.invoke("hisn-engine:block-ip", ip, password),
  unblockIp: (ip, password) => ipcRenderer.invoke("hisn-engine:unblock-ip", ip, password)
}));
