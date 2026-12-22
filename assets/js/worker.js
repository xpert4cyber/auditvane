/* Web Worker for non-blocking M365 UAL, Entra, Defender XDR, Graph & Intune forensic parsing */
importScripts('engine.js');

self.onmessage = function (event) {
  const payload = event.data || {};
  try {
    const input = payload.inputs !== undefined ? payload.inputs : (payload.text || '');
    const options = payload.options || {};
    const result = self.AuditVaneEngine.analyzeLogs(input, options);
    self.postMessage({ id: payload.id, ok: true, result: result });
  } catch (err) {
    self.postMessage({ id: payload.id, ok: false, error: err && err.message ? err.message : 'Parse error' });
  }
};
