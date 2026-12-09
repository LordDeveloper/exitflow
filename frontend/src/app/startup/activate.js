

export function initializeResumesession(runtime) {
runtime.resumeSession = runtime.loadSavedLogin();
runtime.emptyClientCards();
if (runtime.resumeSession) void runtime.connectAndStart();
runtime.bindServerAgents();
void runtime.localDashboard('client-names').then(names => {
      for (const [identity, name] of Object.entries(names)) {
          if (!runtime.clientNames.has(identity)) runtime.clientNames.set(identity, name);
      }
      runtime.renderClientCards();
  }).catch(error => {
      if (runtime.monitoring) runtime.setPollStatus('خطا در بارگذاری نام دستگاه‌ها: ' + error.message);
  });
}
