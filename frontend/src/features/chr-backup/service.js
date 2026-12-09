import { asList } from '../../shared/router/utilities.js';

export function initializeExitflowchrbackup(runtime) {
window.exitflowChrBackup = {
      startSession() {
          if (!runtime.monitoring) return null;
          const session = { base: runtime.getBaseUrl(), headers: runtime.getAuthHeaders(false) };
          const generation = runtime.clientConnectionGeneration;
          const isCurrent = () => runtime.monitoring && generation === runtime.clientConnectionGeneration && runtime.getBaseUrl() === session.base
              && runtime.getAuthHeaders(false).Authorization === session.headers.Authorization;
          const request = async (path, method = 'GET', body = null, timeout = 12000) => {
              if (!isCurrent()) throw new Error('CHR session changed');
              const result = await runtime.apiFetch(path, method, body, timeout, session);
              if (!isCurrent()) throw new Error('CHR session changed');
              return result;
          };
          return {
              isCurrent,
              async readFiles() {
                  let rows;
                  try {
                      rows = asList(await request('/file?.proplist=name'));
                  } catch (error) {
                      if (!/400|404|unknown/i.test(error.message)) throw error;
                      rows = asList(await request('/file'));
                  }
                  return rows.filter(row => typeof row.name === 'string' && /\.backup$/i.test(row.name))
                      .map(row => row.name);
              },
              save: (name, password) => request('/system/backup/save', 'POST', { name, password, encryption: 'aes-sha256' }, 60000),
              load: (name, password) => request('/system/backup/load', 'POST', { name, ...(password ? { password } : {}) }, 60000)
          };
      }
  };
}
