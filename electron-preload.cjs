const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("hisnEngine", Object.freeze({
  getStatus: () => ipcRenderer.invoke("hisn-engine:status"),
  setPassword: (password) => ipcRenderer.invoke("hisn-engine:set-password", password),
  verifyPassword: (password) => ipcRenderer.invoke("hisn-engine:verify-password", password),
  changePassword: (currentPassword, newPassword) => ipcRenderer.invoke("hisn-engine:change-password", currentPassword, newPassword),
  applyPolicy: (policy, sessionToken) => ipcRenderer.invoke("hisn-engine:apply-policy", policy, sessionToken),
  refreshSession: (sessionToken) => ipcRenderer.invoke("hisn-engine:refresh-session", sessionToken),
  blockIp: (ip, password, sessionToken) => ipcRenderer.invoke("hisn-engine:block-ip", ip, password, sessionToken),
  unblockIp: (ip, password, sessionToken) => ipcRenderer.invoke("hisn-engine:unblock-ip", ip, password, sessionToken)
}));
