const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("hisnEngine", Object.freeze({
  getStatus: () => ipcRenderer.invoke("hisn-engine:status"),
  blockIp: (ip) => ipcRenderer.invoke("hisn-engine:block-ip", ip),
  unblockIp: (ip) => ipcRenderer.invoke("hisn-engine:unblock-ip", ip)
}));
