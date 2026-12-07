using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Mail;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace PolarniteAudit
{
    internal static class AppPaths
    {
        // POLARNITE_AUDIT_DATA redirects all state (used by tests); normally C:\ProgramData\PolarniteServerAudit.
        private const string DataOverride = "POLARNITE_AUDIT_DATA";
        private static readonly string ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        public static string Root = string.IsNullOrEmpty(Environment.GetEnvironmentVariable(DataOverride))
            ? Path.Combine(ProgramData, "PolarniteServerAudit")
            : Environment.GetEnvironmentVariable(DataOverride);
        private static string LegacyRoot { get { return Path.Combine(ProgramData, "WinFixAudit"); } }
        public static string SettingsFile { get { return Path.Combine(Root, "settings.json"); } }
        public static string StateDir { get { return Path.Combine(Root, "state"); } }
        public static string DraftFile { get { return Path.Combine(StateDir, "current.json"); } }
        public static string LastAnswersFile { get { return Path.Combine(StateDir, "last-answers.json"); } }
        public static string HistoryDir { get { return Path.Combine(StateDir, "history"); } }
        public static string RunsDir { get { return Path.Combine(Root, "runs"); } }
        public static string LogsDir { get { return Path.Combine(Root, "logs"); } }
        public static string BinDir { get { return Path.Combine(Root, "bin"); } }
        public static string InstalledExe { get { return Path.Combine(BinDir, AppInfo.ExeName); } }

        /// <summary>Creates the data folder and limits it to Administrators and SYSTEM (it holds the SMTP secret and audit data).</summary>
        public static void EnsureRoot()
        {
            bool created = !Directory.Exists(Root);
            Directory.CreateDirectory(Root);
            if (created && string.IsNullOrEmpty(Environment.GetEnvironmentVariable(DataOverride))) Harden(Root);
            foreach (string d in new[] { StateDir, HistoryDir, RunsDir, LogsDir, BinDir }) Directory.CreateDirectory(d);
        }

        /// <summary>
        /// One-time move from the app's earlier name (WinFix Server Audit): moves the data folder,
        /// keeping settings, drafts and history, and re-creates the monthly task under the new name.
        /// </summary>
        public static void MigrateLegacy()
        {
            if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable(DataOverride))) return;
            try
            {
                if (Directory.Exists(LegacyRoot) && !Directory.Exists(Root))
                {
                    Directory.Move(LegacyRoot, Root);
                    string oldExe = Path.Combine(BinDir, "WinFixAuditApp.exe");
                    if (File.Exists(oldExe)) File.Delete(oldExe);
                    Log.Write("Moved data from " + LegacyRoot + " to " + Root + ".");
                }
                Scheduler.MigrateLegacyTask();
            }
            catch (Exception ex) { Log.Write("Migration from the earlier app name failed: " + ex.Message); }
        }

        public static void Harden(string dir)
        {
            try
            {
                var sec = new DirectorySecurity();
                sec.SetAccessRuleProtection(true, false);
                var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                Directory.SetAccessControl(dir, sec);
            }
            catch (Exception ex) { Log.Write("Could not restrict permissions on " + dir + ": " + ex.Message); }
        }
    }

    internal static class Log
    {
        private static readonly object Gate = new object();
        public static void Write(string message)
        {
            try
            {
                lock (Gate)
                {
                    Directory.CreateDirectory(AppPaths.LogsDir);
                    string file = Path.Combine(AppPaths.LogsDir, "app-" + DateTime.Now.ToString("yyyy-MM", CultureInfo.InvariantCulture) + ".log");
                    File.AppendAllText(file, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "  " + message + Environment.NewLine);
                }
            }
            catch { }
        }
    }

    internal static class JsonFile
    {
        public static object Read(string path)
        {
            return File.Exists(path) ? J.Parse(File.ReadAllText(path, Encoding.UTF8)) : null;
        }

        public static void Write(string path, object value)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            string tmp = path + ".tmp";
            File.WriteAllText(tmp, J.Serialize(value), new UTF8Encoding(false));
            if (File.Exists(path)) File.Replace(tmp, path, null);
            else File.Move(tmp, path);
        }
    }

    internal sealed class AppSettings
    {
        public string SmtpHost = "mail.smtp2go.com";
        public int SmtpPort = 2525;
        public bool SmtpStartTls = true;
        public string SmtpUser = "";
        public string SmtpPasswordProtected = "";
        public string FromAddress = "jeremy@polarnite.com";
        public string FromName = "Polarnite Server Audit";
        public string ToAddress = "support@polarnite.com";
        public string CompanyName = "Polarnite";
        public string DefaultTenant = "";
        public string NinjaHost = Ninja.DefaultHost;
        public string NinjaClientId = Ninja.DefaultClientId;
        public string ExpectedAgents = "Ninja, Huntress";
        public string SubjectTemplate = "Monthly Server Audit - {tenant} - {server} - {month}";
        public bool DeepAudit = false;
        public bool OnlineUpdateScan = true;
        public bool ExternalExposureCheck = false;
        public int ScheduleDay = 1;
        public string ScheduleTime = "06:00";
        public int KeepRunsMonths = 6;
        public bool AutoSubmit = false;   // scheduled runs submit the ticket themselves (also the NinjaOne field auditAutoSubmit)
        public string LastTechnician = "";

        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("WinFixAudit-SMTP-v1");

        public string[] ExpectedAgentList
        {
            get { return (ExpectedAgents ?? "").Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).Where(s => s.Length > 0).ToArray(); }
        }

        /// <summary>Machine-scoped DPAPI: readable by this computer only, so the GUI and a SYSTEM task share it.</summary>
        public string SmtpPassword
        {
            get
            {
                if (string.IsNullOrEmpty(SmtpPasswordProtected)) return "";
                try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(SmtpPasswordProtected), Entropy, DataProtectionScope.LocalMachine)); }
                catch (Exception ex) { Log.Write("SMTP password could not be decrypted: " + ex.Message); return ""; }
            }
            set
            {
                SmtpPasswordProtected = string.IsNullOrEmpty(value) ? "" :
                    Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(value), Entropy, DataProtectionScope.LocalMachine));
            }
        }

        // Shared values from NinjaOne custom fields win over the local Settings values.
        public string EffectiveSmtpUser { get { string v = NinjaFields.Value(NinjaFields.SmtpUser); return v.Length > 0 ? v : SmtpUser; } }
        public string EffectiveSmtpPassword { get { string v = NinjaFields.Value(NinjaFields.SmtpPassword); return v.Length > 0 ? v : SmtpPassword; } }
        public string EffectiveFromAddress { get { string v = NinjaFields.Value(NinjaFields.SmtpFrom); return v.Length > 0 ? v : FromAddress; } }

        /// <summary>
        /// Whether scheduled runs submit the ticket without a technician. The NinjaOne field auditAutoSubmit
        /// (true/yes/1 or false/no/0, set per organization or device) wins over Settings.
        /// </summary>
        public bool EffectiveAutoSubmit
        {
            get
            {
                bool? f = AutoSubmitFromNinja;
                return f.HasValue ? f.Value : AutoSubmit;
            }
        }

        /// <summary>The auditAutoSubmit field as true/false, or null when it is empty or not a yes/no value.</summary>
        public static bool? AutoSubmitFromNinja
        {
            get
            {
                string v = NinjaFields.Value(NinjaFields.AutoSubmit).Trim().ToLowerInvariant();
                if (v == "true" || v == "yes" || v == "1" || v == "on") return true;
                if (v == "false" || v == "no" || v == "0" || v == "off") return false;
                return null;
            }
        }

        public static AppSettings Load()
        {
            var s = new AppSettings();
            object o;
            try { o = JsonFile.Read(AppPaths.SettingsFile); }
            catch (Exception ex) { Log.Write("Settings unreadable, using defaults: " + ex.Message); return s; }
            if (o == null) return s;
            s.SmtpHost = Or(J.Str(o, "SmtpHost"), s.SmtpHost);
            s.SmtpPort = (int)(J.Num(o, "SmtpPort") ?? s.SmtpPort);
            s.SmtpStartTls = J.Bool(o, "SmtpStartTls") ?? true;
            s.SmtpUser = J.Str(o, "SmtpUser");
            s.SmtpPasswordProtected = J.Str(o, "SmtpPasswordProtected");
            s.FromAddress = Or(J.Str(o, "FromAddress"), s.FromAddress);
            s.FromName = Or(J.Str(o, "FromName"), s.FromName);
            s.ToAddress = Or(J.Str(o, "ToAddress"), s.ToAddress);
            s.CompanyName = Or(J.Str(o, "CompanyName"), s.CompanyName);
            s.DefaultTenant = J.Str(o, "DefaultTenant");
            s.NinjaHost = Or(J.Str(o, "NinjaHost"), s.NinjaHost);
            s.NinjaClientId = Or(J.Str(o, "NinjaClientId"), s.NinjaClientId);
            if (J.Get(o, "ExpectedAgents") != null) s.ExpectedAgents = J.Str(o, "ExpectedAgents");
            s.SubjectTemplate = Or(J.Str(o, "SubjectTemplate"), s.SubjectTemplate);
            s.DeepAudit = J.Bool(o, "DeepAudit") ?? false;
            s.OnlineUpdateScan = J.Bool(o, "OnlineUpdateScan") ?? true;
            s.ExternalExposureCheck = J.Bool(o, "ExternalExposureCheck") ?? false;
            s.ScheduleDay = (int)(J.Num(o, "ScheduleDay") ?? 1);
            s.ScheduleTime = Or(J.Str(o, "ScheduleTime"), "06:00");
            s.KeepRunsMonths = (int)(J.Num(o, "KeepRunsMonths") ?? 6);
            s.LastTechnician = J.Str(o, "LastTechnician");
            s.AutoSubmit = J.Bool(o, "AutoSubmit") ?? false;
            return s;
        }

        public void Save()
        {
            AppPaths.EnsureRoot();
            JsonFile.Write(AppPaths.SettingsFile, new Dictionary<string, object>
            {
                { "SmtpHost", SmtpHost }, { "SmtpPort", SmtpPort }, { "SmtpStartTls", SmtpStartTls }, { "SmtpUser", SmtpUser },
                { "SmtpPasswordProtected", SmtpPasswordProtected }, { "FromAddress", FromAddress }, { "FromName", FromName },
                { "ToAddress", ToAddress }, { "CompanyName", CompanyName }, { "DefaultTenant", DefaultTenant }, { "NinjaHost", NinjaHost }, { "NinjaClientId", NinjaClientId },
                { "ExpectedAgents", ExpectedAgents }, { "SubjectTemplate", SubjectTemplate }, { "DeepAudit", DeepAudit },
                { "OnlineUpdateScan", OnlineUpdateScan }, { "ExternalExposureCheck", ExternalExposureCheck }, { "ScheduleDay", ScheduleDay }, { "ScheduleTime", ScheduleTime },
                { "KeepRunsMonths", KeepRunsMonths }, { "LastTechnician", LastTechnician }, { "AutoSubmit", AutoSubmit }
            });
        }

        public List<string> ValidateMail()
        {
            var p = new List<string>();
            if (string.IsNullOrWhiteSpace(SmtpHost)) p.Add("SMTP server is not set (Settings).");
            if (SmtpPort == 465 || SmtpPort == 8465 || SmtpPort == 443) p.Add("Port " + SmtpPort + " (SSL-only) is not supported. Use 2525, 587 or 25 with TLS.");
            if (!IsEmail(EffectiveFromAddress)) p.Add("From address is not a valid email address (Settings or the NinjaOne field " + NinjaFields.SmtpFrom + ").");
            if (!IsEmail(ToAddress)) p.Add("Ticket address is not a valid email address (Settings).");
            // SMTP2GO never relays without a login; other servers (an internal relay) may.
            if (NeedsLogin)
            {
                if (string.IsNullOrWhiteSpace(EffectiveSmtpUser)) p.Add("No SMTP username: " + Reason(NinjaFields.SmtpUser, SmtpUser) + ".");
                if (string.IsNullOrEmpty(EffectiveSmtpPassword)) p.Add("No SMTP password: " + Reason(NinjaFields.SmtpPassword, SmtpPassword) + ".");
            }
            return p;
        }

        public static bool IsEmail(string s)
        {
            return !string.IsNullOrWhiteSpace(s) && Regex.IsMatch(s.Trim(), @"^[^@\s]+@[^@\s]+\.[^@\s]+$");
        }

        private static string Or(string a, string b) { return string.IsNullOrEmpty(a) ? b : a; }

        public bool NeedsLogin { get { return (SmtpHost ?? "").IndexOf("smtp2go", StringComparison.OrdinalIgnoreCase) >= 0; } }

        private static string Reason(string field, string local)
        {
            string why = NinjaFields.Why(field);
            return (why.Length > 0 ? why : "the NinjaOne field " + field + " is empty") + (string.IsNullOrEmpty(local) ? ", and none is entered in Settings" : "");
        }
    }

    internal static class DraftStore
    {
        public static DraftState Load()
        {
            try { object o = JsonFile.Read(AppPaths.DraftFile); return o == null ? null : DraftState.FromDict(o); }
            catch (Exception ex) { Log.Write("Draft unreadable: " + ex.Message); return null; }
        }

        public static void Save(DraftState d)
        {
            AppPaths.EnsureRoot();
            JsonFile.Write(AppPaths.DraftFile, d.ToDict());
        }

        public static DraftState LoadLastAnswers()
        {
            try { object o = JsonFile.Read(AppPaths.LastAnswersFile); return o == null ? null : DraftState.FromDict(o); }
            catch { return null; }
        }

        /// <summary>Records a submitted audit: last answers for next month's prefill and a history copy.</summary>
        public static void RecordSubmission(DraftState d)
        {
            JsonFile.Write(AppPaths.LastAnswersFile, d.ToDict());
            string name = "submitted-" + (string.IsNullOrEmpty(d.MonthKey) ? "unknown" : d.MonthKey) + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + ".json";
            JsonFile.Write(Path.Combine(AppPaths.HistoryDir, name), d.ToDict());
        }

        /// <summary>A new month's draft: previous identity fields and notes carried forward, statuses reset.</summary>
        public static DraftState NewDraft(string reportPath, AuditAnalysis a, AppSettings s, string source)
        {
            var d = new DraftState { ReportPath = reportPath, MonthKey = a.MonthKey, Source = source, CreatedAt = DateTime.Now.ToString("o", CultureInfo.InvariantCulture) };
            DraftState last = LoadLastAnswers();
            // Client name: a name a technician typed last month, else the Entra tenant, else last month's, the Settings default or the AD domain.
            if (last != null && last.TenantSource == "Technician" && !string.IsNullOrEmpty(last.Tenant)) { d.Tenant = last.Tenant; d.TenantSource = "Technician"; }
            else if (!string.IsNullOrEmpty(a.ClientName)) { d.Tenant = a.ClientName; d.TenantSource = a.ClientNameSource; }
            else d.Tenant = !string.IsNullOrEmpty(last == null ? "" : last.Tenant) ? last.Tenant : (!string.IsNullOrEmpty(s.DefaultTenant) ? s.DefaultTenant : a.DefaultTenant);
            d.Technician = s.LastTechnician;
            if (last != null)
            {
                d.ServerPurpose = last.ServerPurpose;
                foreach (var kv in last.Manual)
                {
                    // Carry the technician's own notes only; automatic notes are rebuilt from this month's evidence.
                    string notes = kv.Value.Notes ?? "";
                    if (kv.Value.AutoSet || notes.StartsWith(ManualAnswer.AutoPrefix, StringComparison.Ordinal) || notes.StartsWith(ManualAnswer.HintPrefix, StringComparison.Ordinal)) notes = "";
                    d.Manual[kv.Key] = new ManualAnswer { Status = ManualCatalog.NotChecked, Notes = notes };
                }
            }
            return d;
        }
    }

    /// <summary>A technician's rating for one finding on this server, kept for future audits.</summary>
    internal sealed class FindingOverride
    {
        public string Key = "", Rating = "", Reason = "", By = "", At = "", Title = "";
    }

    /// <summary>
    /// Per-server finding overrides (state\overrides.json). For example: this client has no Huntress
    /// licence, so "Huntress agent is not installed" is Accepted. Matched by finding key every month.
    /// </summary>
    internal static class OverrideStore
    {
        public static string FilePath { get { return Path.Combine(AppPaths.StateDir, "overrides.json"); } }
        public static readonly string[] Ratings = { "Critical", "Warning", "Best practice", "Pass", "Accepted" };

        public static Dictionary<string, FindingOverride> Load()
        {
            var all = new Dictionary<string, FindingOverride>(StringComparer.Ordinal);
            try
            {
                foreach (object o in J.List(JsonFile.Read(FilePath)))
                {
                    var x = new FindingOverride { Key = J.Str(o, "Key"), Rating = J.Str(o, "Rating"), Reason = J.Str(o, "Reason"), By = J.Str(o, "By"), At = J.Str(o, "At"), Title = J.Str(o, "Title") };
                    if (x.Key.Length > 0 && Parse(x.Rating).HasValue) all[x.Key] = x;
                }
            }
            catch (Exception ex) { Log.Write("Could not read finding overrides: " + ex.Message); }
            return all;
        }

        public static void Save(Dictionary<string, FindingOverride> all)
        {
            AppPaths.EnsureRoot();
            JsonFile.Write(FilePath, all.Values.OrderBy(x => x.Key).Select(x => new Dictionary<string, object>
            {
                { "Key", x.Key }, { "Rating", x.Rating }, { "Reason", x.Reason }, { "By", x.By }, { "At", x.At }, { "Title", x.Title }
            }).ToList());
        }

        public static Severity? Parse(string rating)
        {
            switch ((rating ?? "").Trim())
            {
                case "Critical": return Severity.Critical;
                case "Warning": return Severity.Warning;
                case "Best practice": return Severity.Info;
                case "Pass": return Severity.Pass;
                case "Accepted": return Severity.Accepted;
                default: return null;
            }
        }
    }

    internal sealed class CollectorOptions
    {
        public bool DeepAudit;
        public bool OnlineUpdateScan = true;
        public bool ExternalExposureCheck;
    }

    /// <summary>Runs the embedded Export-WinFixAudit.ps1 in Windows PowerShell and returns the report path.</summary>
    internal static class CollectorRunner
    {
        public const string ResourceName = "Export-WinFixAudit.ps1";

        public static string CollectorVersion()
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName))
            {
                if (s == null) return "missing";
                using (var r = new StreamReader(s))
                {
                    Match m = Regex.Match(r.ReadToEnd(), @"WinFix audit (\d+(\.\d+)*)");
                    return m.Success ? m.Groups[1].Value : "unknown";
                }
            }
        }

        private static string PowerShellPath()
        {
            string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string sub = Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess ? "Sysnative" : "System32";
            return Path.Combine(windir, sub, @"WindowsPowerShell\v1.0\powershell.exe");
        }

        public static string Run(CollectorOptions options, Action<string> onLine, CancellationToken cancel)
        {
            AppPaths.EnsureRoot();
            string runDir = Path.Combine(AppPaths.RunsDir, DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture));
            Directory.CreateDirectory(runDir);
            string script = Path.Combine(runDir, ResourceName);
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName))
            {
                if (s == null) throw new InvalidOperationException("The audit collector is not embedded in this build.");
                using (var f = File.Create(script)) s.CopyTo(f);
            }

            var args = new StringBuilder("-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + script + "\" -NoOpen -OutputDirectory \"" + runDir + "\"");
            if (options.DeepAudit) args.Append(" -DeepAudit");
            if (!options.OnlineUpdateScan) args.Append(" -SkipOnlineUpdateScan");
            if (options.ExternalExposureCheck) args.Append(" -ExternalExposureCheck");

            var psi = new ProcessStartInfo(PowerShellPath(), args.ToString())
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
                WorkingDirectory = runDir, StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
            };
            Log.Write("Starting collector in " + runDir);
            using (var p = new Process { StartInfo = psi })
            {
                p.OutputDataReceived += (o, e) => { if (e.Data != null) onLine(e.Data); };
                p.ErrorDataReceived += (o, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) onLine("ERROR: " + e.Data); };
                p.Start();
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                while (!p.WaitForExit(500))
                {
                    if (cancel.IsCancellationRequested)
                    {
                        KillTree(p.Id);
                        p.WaitForExit(10000);
                        onLine("Audit cancelled.");
                        break;
                    }
                }
                p.WaitForExit();
                Log.Write("Collector exited with code " + (p.HasExited ? p.ExitCode.ToString(CultureInfo.InvariantCulture) : "?"));
            }
            try { File.Delete(script); } catch { }
            string report = FindReport(runDir);
            if (report == null) throw new InvalidOperationException("The collector did not produce a report. See the Collection log tab.");
            return report;
        }

        public static string FindReport(string dir)
        {
            var files = Directory.GetFiles(dir, "WinFixAudit-*.json").Where(f => !f.EndsWith("-EVIDENCE-TEMPLATE.json", StringComparison.OrdinalIgnoreCase)).ToList();
            string final = files.Where(f => !f.EndsWith("-PARTIAL.json", StringComparison.OrdinalIgnoreCase)).OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
            return final ?? files.OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
        }

        private static void KillTree(int pid)
        {
            try
            {
                var k = Process.Start(new ProcessStartInfo("taskkill.exe", "/PID " + pid + " /T /F") { UseShellExecute = false, CreateNoWindow = true });
                if (k != null) k.WaitForExit(15000);
            }
            catch (Exception ex) { Log.Write("taskkill failed: " + ex.Message); }
        }

        /// <summary>Deletes old run folders, keeping the one the current draft uses.</summary>
        public static void PruneRuns(int keepMonths, string keepReport)
        {
            try
            {
                DateTime cutoff = DateTime.Now.AddMonths(-Math.Max(1, keepMonths));
                string keepDir = string.IsNullOrEmpty(keepReport) ? "" : Path.GetDirectoryName(keepReport);
                foreach (string dir in Directory.GetDirectories(AppPaths.RunsDir))
                {
                    if (string.Equals(dir, keepDir, StringComparison.OrdinalIgnoreCase)) continue;
                    if (Directory.GetCreationTime(dir) < cutoff) Directory.Delete(dir, true);
                }
            }
            catch (Exception ex) { Log.Write("Prune failed: " + ex.Message); }
        }
    }

    internal static class Scheduler
    {
        public const string TaskName = @"\Polarnite\Monthly Server Audit";
        private const string LegacyTaskName = @"\WinFix\Monthly Server Audit";

        private static string Run(string args, out int exitCode)
        {
            var psi = new ProcessStartInfo("schtasks.exe", args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            using (Process p = Process.Start(psi))
            {
                string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
                p.WaitForExit();
                exitCode = p.ExitCode;
                return output.Trim();
            }
        }

        /// <summary>Copies this exe to ProgramData and registers a monthly SYSTEM task that collects and saves a draft.</summary>
        public static string Install(AppSettings s)
        {
            AppPaths.EnsureRoot();
            string self = Assembly.GetExecutingAssembly().Location;
            if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(AppPaths.InstalledExe), StringComparison.OrdinalIgnoreCase))
                File.Copy(self, AppPaths.InstalledExe, true);
            int day = Math.Max(1, Math.Min(28, s.ScheduleDay));
            DateTime t;
            if (!DateTime.TryParseExact(s.ScheduleTime, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out t))
                throw new ArgumentException("Schedule time must be HH:mm (24-hour).");
            string args = "/Create /F /TN \"" + TaskName + "\" /TR \"\\\"" + AppPaths.InstalledExe + "\\\" --scheduled\" /SC MONTHLY /D " + day +
                " /ST " + t.ToString("HH:mm", CultureInfo.InvariantCulture) + " /RU SYSTEM /RL HIGHEST";
            int code;
            string output = Run(args, out code);
            Log.Write("schtasks create: " + code + " " + output);
            if (code != 0) throw new InvalidOperationException("schtasks failed: " + output);
            return "Runs on day " + day + " of each month at " + t.ToString("HH:mm", CultureInfo.InvariantCulture) + " as SYSTEM.";
        }

        /// <summary>Replaces a task created under the earlier app name with one under the new name.</summary>
        public static void MigrateLegacyTask()
        {
            int code;
            Run("/Query /TN \"" + LegacyTaskName + "\"", out code);
            if (code != 0) return;
            Install(AppSettings.Load());
            Run("/Delete /F /TN \"" + LegacyTaskName + "\"", out code);
            Log.Write("Replaced the earlier scheduled task " + LegacyTaskName + " with " + TaskName + ".");
        }

        public static void Remove()
        {
            int code;
            string output = Run("/Delete /F /TN \"" + TaskName + "\"", out code);
            Log.Write("schtasks delete: " + code + " " + output);
            if (code != 0) throw new InvalidOperationException("schtasks failed: " + output);
        }

        public static string Status()
        {
            int code;
            string output = Run("/Query /TN \"" + TaskName + "\" /FO LIST /V", out code);
            if (code != 0) return "Not scheduled";
            Match next = Regex.Match(output, @"Next Run Time:\s*(.+)");
            Match last = Regex.Match(output, @"Last Run Time:\s*(.+)");
            string s = "Scheduled";
            if (next.Success) s += " — next run " + next.Groups[1].Value.Trim();
            if (last.Success && !last.Groups[1].Value.Contains("1999") && !last.Groups[1].Value.Contains("N/A")) s += ", last run " + last.Groups[1].Value.Trim();
            return s;
        }
    }

    internal static class Mailer
    {
        public static void Send(AppSettings s, string subject, string html, string text, string attachmentPath, string pickupDirectory)
        {
            ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072; // TLS 1.2 on .NET 4.5 / Server 2012 R2
            using (var msg = new MailMessage())
            {
                msg.From = new MailAddress(s.EffectiveFromAddress.Trim(), string.IsNullOrWhiteSpace(s.FromName) ? null : s.FromName.Trim());
                msg.To.Add(new MailAddress(s.ToAddress.Trim()));
                msg.Subject = subject;
                msg.SubjectEncoding = Encoding.UTF8;
                msg.BodyEncoding = Encoding.UTF8;
                msg.AlternateViews.Add(AlternateView.CreateAlternateViewFromString(text, Encoding.UTF8, "text/plain"));
                msg.AlternateViews.Add(AlternateView.CreateAlternateViewFromString(html, Encoding.UTF8, "text/html"));
                if (!string.IsNullOrEmpty(attachmentPath))
                    msg.Attachments.Add(new Attachment(attachmentPath, "application/pdf") { Name = Path.GetFileName(attachmentPath) });
                using (var client = new SmtpClient())
                {
                    client.Timeout = 120000;
                    if (!string.IsNullOrEmpty(pickupDirectory))
                    {
                        Directory.CreateDirectory(pickupDirectory);
                        client.DeliveryMethod = SmtpDeliveryMethod.SpecifiedPickupDirectory;
                        client.PickupDirectoryLocation = pickupDirectory;
                    }
                    else
                    {
                        client.Host = s.SmtpHost.Trim();
                        client.Port = s.SmtpPort;
                        client.EnableSsl = s.SmtpStartTls;
                        client.DeliveryMethod = SmtpDeliveryMethod.Network;
                        string user = s.EffectiveSmtpUser;
                        if (!string.IsNullOrWhiteSpace(user))
                        {
                            client.UseDefaultCredentials = false;
                            client.Credentials = new NetworkCredential(user.Trim(), s.EffectiveSmtpPassword);
                        }
                    }
                    try { client.Send(msg); }
                    catch (SmtpException ex)
                    {
                        string m = ex.Message + " " + (ex.InnerException != null ? ex.InnerException.Message : "");
                        if (m.IndexOf("relay", StringComparison.OrdinalIgnoreCase) >= 0 || m.IndexOf("authenticat", StringComparison.OrdinalIgnoreCase) >= 0 || m.IndexOf("5.7.", StringComparison.Ordinal) >= 0)
                            throw new InvalidOperationException("The mail server (" + s.SmtpHost + ") refused the login or did not get one. " +
                                (string.IsNullOrWhiteSpace(s.EffectiveSmtpUser) ? "No SMTP username was found on this computer." : "Check the SMTP2GO username and password (NinjaOne fields " + NinjaFields.SmtpUser + " / " + NinjaFields.SmtpPassword + ", or Settings), and that " + s.EffectiveFromAddress + " is a verified sender in SMTP2GO."), ex);
                        throw;
                    }
                }
            }
        }
    }
}
