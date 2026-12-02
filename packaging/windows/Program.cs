using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

internal static class Program
{
    internal const string Origin = "http://127.0.0.1:17842";

    [STAThread]
    private static int Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        bool smoke = args.Contains("--smoke-test");
        string data = smoke
            ? Path.Combine(Path.GetTempPath(), "exitflow-smoke-" + Guid.NewGuid())
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Exitflow");
        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        try
        {
            using var backend = StartBackend(data);
            backend.StandardInput.WriteLine(token);
            backend.StandardInput.Flush();
            try
            {
                string? ready = backend.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15)).GetAwaiter().GetResult();
                if (ready != "READY")
                    throw new InvalidOperationException("سرویس داخلی راه‌اندازی نشد. اگر Exitflow باز است، ابتدا آن را ببندید.");
                using var window = new Dashboard(data, token, smoke);
                Application.Run(window);
                return window.Result;
            }
            finally
            {
                backend.StandardInput.Close();
                if (!backend.WaitForExit(3000))
                    backend.Kill(entireProcessTree: true);
            }
        }
        catch (Exception error)
        {
            if (!smoke)
                MessageBox.Show(error.Message, "Exitflow", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
        finally
        {
            if (smoke && Directory.Exists(data))
            {
                try { Directory.Delete(data, recursive: true); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    private static Process StartBackend(string data)
    {
        var config = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "backend", "exitflow-backend.exe"))
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            CreateNoWindow = true,
        };
        config.ArgumentList.Add(data);
        return Process.Start(config) ?? throw new InvalidOperationException("سرویس داخلی راه‌اندازی نشد.");
    }
}

internal sealed class Dashboard : Form
{
    private readonly WebView2 view = new() { Dock = DockStyle.Fill };
    internal int Result { get; private set; }

    internal Dashboard(string data, string token, bool smoke)
    {
        Text = "Exitflow";
        Size = new Size(1320, 900);
        Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        var menu = new MenuStrip();
        var app = new ToolStripMenuItem("برنامه");
        app.DropDownItems.Add(new ToolStripMenuItem("خروج", null, (_, _) => Close()));
        menu.Items.Add(app);
        MainMenuStrip = menu;
        Controls.Add(view);
        Controls.Add(menu);
        Result = smoke ? 1 : 0;
        Shown += async (_, _) =>
        {
            using var timer = new System.Windows.Forms.Timer { Interval = 25000 };
            void Fail() { Result = 1; Close(); }
            timer.Tick += (_, _) => Fail();
            if (smoke) timer.Start();
            try
            {
                var environment = await CoreWebView2Environment.CreateAsync(userDataFolder: Path.Combine(data, "webview2"));
                await view.EnsureCoreWebView2Async(environment);
                var core = view.CoreWebView2;
                core.Settings.IsWebMessageEnabled = false;
                core.Settings.AreHostObjectsAllowed = false;
                core.Settings.AreDevToolsEnabled = false;
                core.NavigationStarting += (_, navigation) => navigation.Cancel = !IsDashboard(navigation.Uri);
                core.NewWindowRequested += (_, window) => window.Handled = true;
                core.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All,
                    CoreWebView2WebResourceRequestSourceKinds.All);
                core.WebResourceRequested += (_, resource) =>
                {
                    if (IsDashboard(resource.Request.Uri))
                        resource.Request.Headers.SetHeader("X-Exitflow-Desktop", token);
                    else if (!resource.Request.Uri.StartsWith("blob:", StringComparison.Ordinal) &&
                             !resource.Request.Uri.StartsWith("data:", StringComparison.Ordinal))
                        resource.Response = environment.CreateWebResourceResponse(null, 403, "Forbidden", "");
                };
                if (smoke)
                {
                    var finished = new TaskCompletionSource<bool>();
                    core.NavigationCompleted += (_, navigation) => finished.TrySetResult(navigation.IsSuccess);
                    core.Navigate(Program.Origin);
                    if (await finished.Task &&
                        await core.ExecuteScriptAsync("""
                        (() => {
                            const request = new XMLHttpRequest();
                            request.open('GET', '/dashboard/desktop-update/status', false);
                            request.send();
                            return request.status === 200 && JSON.parse(request.responseText).installed_version &&
                            document.getElementById('desktopUpdateBtn')?.hidden === false;
                        })()
                        """) == "true")
                        Result = 0;
                    Close();
                }
                else
                    core.Navigate(Program.Origin);
            }
            catch (Exception error)
            {
                if (!smoke)
                    MessageBox.Show(this, error.Message, "Exitflow", MessageBoxButtons.OK, MessageBoxIcon.Error);
                Fail();
            }
        };
    }

    private static bool IsDashboard(string url)
    {
        return Uri.TryCreate(url, UriKind.Absolute, out var address) &&
               address.GetLeftPart(UriPartial.Authority) == Program.Origin;
    }

}
