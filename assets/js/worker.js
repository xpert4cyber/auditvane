/* Web Worker for non-blocking M365 UAL & Entra Sign-In forensic parsing */
importScripts('engine.js');

self.onmessage = function (event) {
  const payload = event.data || {};
  try {
    const input = payload.inputs !== undefined ? payload.inputs : (payload.text || '');
    const result = self.AuditVaneEngine.analyzeLogs(input);
    self.postMessage({ id: payload.id, ok: true, result: result });
  } catch (err) {
    self.postMessage({ id: payload.id, ok: false, error: err && err.message ? err.message : 'Parse error' });
  }
};
