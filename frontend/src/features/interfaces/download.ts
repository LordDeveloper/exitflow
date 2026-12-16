export async function downloadInterfaceConfig(session: number, name: string): Promise<void> {
  const config = await window.exitflowInterfaces.exportConfig(session, name);
  const url = URL.createObjectURL(new Blob([config.content], { type: 'text/plain;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = config.filename;
  try {
    document.body.append(link);
    link.click();
  } finally {
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  }
}
