using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace PolarniteAudit
{
    /// <summary>Builds the ticket email (subject, HTML and text bodies) and the PDF file.</summary>
    internal static class TicketComposer
    {
        public static string Subject(AppSettings s, AuditAnalysis a, DraftState d)
        {
            string t = string.IsNullOrWhiteSpace(s.SubjectTemplate) ? "Monthly Server Audit - {tenant} - {server} - {month}" : s.SubjectTemplate;
            return t.Replace("{tenant}", d.Tenant.Trim()).Replace("{server}", a.ServerName).Replace("{month}", a.MonthLabel)
                    .Replace("{status}", ReportPdf.OverallLabel(ReportPdf.Overall(a, d)));
        }

        public static string PdfFileName(AuditAnalysis a, DraftState d)
        {
            string tenant = Regex.Replace(d.Tenant ?? "", @"[^A-Za-z0-9._-]+", "-").Trim('-');
            string server = Regex.Replace(a.ServerName, @"[^A-Za-z0-9._-]+", "-");
            return "Server-Audit_" + (tenant.Length > 0 ? tenant + "_" : "") + server + "_" + a.MonthKey + ".pdf";
        }

        /// <summary>Writes the PDF next to the collector output and returns its path.</summary>
        public static string WritePdf(AuditAnalysis a, DraftState d, AppSettings s, string reportPath)
        {
            string dir = Path.GetDirectoryName(reportPath);
            string path = Path.Combine(dir, PdfFileName(a, d));
            File.WriteAllBytes(path, ReportPdf.Render(a, d, s.CompanyName));
            return path;
        }

        private static string Hex(Rgb c)
        {
            return "#" + ((int)Math.Round(c.R * 255)).ToString("X2") + ((int)Math.Round(c.G * 255)).ToString("X2") + ((int)Math.Round(c.B * 255)).ToString("X2");
        }

        private static string Chip(string text, Severity s)
        {
            string[] tint = { "#FEE2E2", "#FEF3C7", "#DBEAFE", "#DCFCE7", "#F3F4F6" };
            string[] ink = { "#B91C1C", "#B45309", "#1D4ED8", "#15803D", "#4B5563" };
            return "<span style=\"display:inline-block;background:" + tint[(int)s] + ";color:" + ink[(int)s] +
                   ";border-radius:10px;padding:2px 9px;font-size:11px;font-weight:bold;letter-spacing:.4px;white-space:nowrap\">" + J.HtmlEncode(text.ToUpperInvariant()) + "</span>";
        }

        public static string Html(AppSettings s, AuditAnalysis a, DraftState d, string pdfName)
        {
            Severity overall = ReportPdf.Overall(a, d);
            var items = ManualCatalog.For(a);
            var sb = new StringBuilder();
            sb.Append("<div style=\"font-family:'Segoe UI',Arial,sans-serif;color:#111827;font-size:14px;line-height:1.45;max-width:720px\">");
            sb.Append("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"background:#0F2741;border-radius:10px;border-bottom:4px solid #38BDF8\"><tr>");
            sb.Append("<td style=\"padding:22px 26px\"><div style=\"color:#93C5FD;font-size:11px;font-weight:bold;letter-spacing:1.6px\">")
              .Append(J.HtmlEncode((s.CompanyName + " · Monthly Server Audit").ToUpperInvariant())).Append("</div>");
            sb.Append("<div style=\"color:#FFFFFF;font-size:26px;font-weight:bold;margin-top:6px\">").Append(J.HtmlEncode(a.ServerName)).Append("</div>");
            sb.Append("<div style=\"color:#CBD5E1;font-size:15px;margin-top:2px\">").Append(J.HtmlEncode(d.Tenant + " · " + a.MonthLabel)).Append("</div></td>");
            sb.Append("<td align=\"right\" style=\"padding:22px 26px;vertical-align:middle\"><span style=\"display:inline-block;background:")
              .Append(Hex(ReportPdf.Strong(overall))).Append(";color:#FFFFFF;border-radius:16px;padding:7px 16px;font-size:12px;font-weight:bold;letter-spacing:.8px;white-space:nowrap\">")
              .Append(J.HtmlEncode(ReportPdf.OverallLabel(overall).ToUpperInvariant())).Append("</span></td></tr></table>");

            // KPI row
            int answered = items.Count(i => d.Answer(i.Id).Status != ManualCatalog.NotChecked);
            var kpis = new[]
            {
                new KeyValuePair<string, string>(a.Count(Severity.Critical).ToString(CultureInfo.InvariantCulture), "Critical"),
                new KeyValuePair<string, string>(a.Count(Severity.Warning).ToString(CultureInfo.InvariantCulture), "Warnings"),
                new KeyValuePair<string, string>(a.Count(Severity.Pass).ToString(CultureInfo.InvariantCulture), "Passed"),
                new KeyValuePair<string, string>(answered + "/" + items.Count, "Manual checks"),
            };
            string[] kpiColor = { "#DC2626", "#D97706", "#16A34A", "#2563EB" };
            sb.Append("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"8\" style=\"margin:14px 0 6px -8px\"><tr>");
            for (int i = 0; i < kpis.Length; i++)
                sb.Append("<td width=\"25%\" style=\"background:#F9FAFB;border:1px solid #E5E7EB;border-left:4px solid ").Append(kpiColor[i])
                  .Append(";border-radius:8px;padding:10px 14px\"><div style=\"font-size:24px;font-weight:bold;color:").Append(kpiColor[i]).Append("\">")
                  .Append(kpis[i].Key).Append("</div><div style=\"font-size:11px;font-weight:bold;color:#374151;letter-spacing:.6px\">")
                  .Append(kpis[i].Value.ToUpperInvariant()).Append("</div></td>");
            sb.Append("</tr></table>");

            if (a.PreviousAuditTime.HasValue)
                sb.Append("<p style=\"margin:6px 0 2px;color:#374151\"><b>Since the last audit</b> (").Append(J.HtmlEncode(J.FormatDate(a.PreviousAuditTime))).Append("): critical ")
                  .Append(a.PreviousCritical).Append(" \u2192 ").Append(a.Count(Severity.Critical)).Append(", warnings ").Append(a.PreviousWarning).Append(" \u2192 ").Append(a.Count(Severity.Warning))
                  .Append(", ").Append(J.HtmlEncode(J.Plural(a.Resolved.Count, "issue", "issues"))).Append(" resolved, ").Append(a.Findings.Count(f => f.IsNew)).Append(" new.</p>");

            // Snapshot line
            sb.Append("<p style=\"margin:8px 0 4px;color:#374151\">");
            sb.Append(J.HtmlEncode(a.OsName));
            if (!string.IsNullOrEmpty(a.OsSupportText)) sb.Append(" — ").Append(J.HtmlEncode(a.OsSupportText));
            if (!string.IsNullOrEmpty(d.ServerPurpose)) sb.Append("<br>Role: ").Append(J.HtmlEncode(d.ServerPurpose));
            sb.Append("<br>Audited ").Append(J.HtmlEncode(J.FormatDateTime(a.AuditTime))).Append(" by ").Append(J.HtmlEncode(d.Technician)).Append("</p>");

            if (!string.IsNullOrWhiteSpace(d.Summary))
                sb.Append("<div style=\"background:#F9FAFB;border-left:4px solid #2563EB;border-radius:6px;padding:10px 14px;margin:12px 0\"><div style=\"font-size:11px;font-weight:bold;color:#6B7280;letter-spacing:.7px\">TECHNICIAN NOTES</div>")
                  .Append(J.HtmlEncode(d.Summary.Trim())).Append("</div>");

            // Every critical (needs a ticket), then warnings up to 10 rows; best practice only as a count. The PDF has the rest.
            var critical = a.Findings.Where(f => f.Severity == Severity.Critical).ToList();
            var manualIssues = items.Where(i => d.Answer(i.Id).Status == ManualCatalog.Issue && !d.Answer(i.Id).AutoSet).ToList(); // auto-filled issues already appear as findings
            var warnings = a.Findings.Where(f => f.Severity == Severity.Warning).ToList();
            sb.Append("<h3 style=\"font-size:16px;margin:18px 0 6px\">Needs a ticket</h3>");
            if (critical.Count == 0 && manualIssues.Count == 0) sb.Append("<p style=\"color:#15803D\">Nothing needs a fix ticket this month.</p>");
            else
            {
                sb.Append("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"border-collapse:collapse\">");
                foreach (Finding f in critical) FindingRow(sb, d, f);
                foreach (ManualItemDef item in manualIssues)
                    sb.Append("<tr><td style=\"padding:8px 10px 8px 0;border-bottom:1px solid #E5E7EB;vertical-align:top;width:96px\">").Append(Chip("Manual", Severity.Critical))
                      .Append("</td><td style=\"padding:8px 0;border-bottom:1px solid #E5E7EB\"><b>").Append(J.HtmlEncode(item.Title)).Append("</b><br><span style=\"color:#6B7280;font-size:13px\">")
                      .Append(J.HtmlEncode(d.Answer(item.Id).Notes.Trim())).Append("</span></td></tr>");
                sb.Append("</table>");
            }
            sb.Append("<h3 style=\"font-size:16px;margin:18px 0 6px\">Warnings (noted, no ticket)</h3>");
            if (warnings.Count == 0) sb.Append("<p style=\"color:#15803D\">No warnings.</p>");
            else
            {
                sb.Append("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"border-collapse:collapse\">");
                foreach (Finding f in warnings.Take(10)) FindingRow(sb, d, f);
                sb.Append("</table>");
                if (warnings.Count > 10)
                    sb.Append("<p style=\"color:#6B7280;font-size:13px;margin:8px 0 0\">+ ").Append(J.HtmlEncode(J.Plural(warnings.Count - 10, "more warning", "more warnings"))).Append(" in the attached report.</p>");
            }
            int accepted = a.Count(Severity.Accepted);
            if (accepted > 0)
                sb.Append("<p style=\"color:#6B7280;font-size:13px;margin:10px 0 0\">").Append(J.HtmlEncode(J.Plural(accepted, "finding was", "findings were") + " accepted by the technician (not counted): " +
                    string.Join("; ", a.Findings.Where(f => f.Severity == Severity.Accepted).Select(f => f.Title).Take(6).ToArray()) + ".")).Append("</p>");
            int practice = a.Count(Severity.Info);
            if (practice > 0)
                sb.Append("<p style=\"color:#6B7280;font-size:13px;margin:10px 0 0\">").Append(J.HtmlEncode(J.Plural(practice, "best-practice recommendation is", "best-practice recommendations are"))).Append(" listed in the attached report (no ticket needed).</p>");

            sb.Append("<h3 style=\"font-size:16px;margin:18px 0 6px\">Manual verification</h3>");
            sb.Append("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"border-collapse:collapse\">");
            foreach (ManualItemDef item in items)
            {
                ManualAnswer ans = d.Answer(item.Id);
                sb.Append("<tr><td style=\"padding:7px 10px 7px 0;border-bottom:1px solid #E5E7EB;vertical-align:top;width:110px\">").Append(Chip(ans.Status, ReportPdf.ManualSeverity(ans.Status)))
                  .Append("</td><td style=\"padding:7px 0;border-bottom:1px solid #E5E7EB\">").Append(J.HtmlEncode(item.Title));
                if (!string.IsNullOrWhiteSpace(ans.Notes)) sb.Append("<br><span style=\"color:#6B7280;font-size:13px\">").Append(J.HtmlEncode(ans.Notes.Trim())).Append("</span>");
                sb.Append("</td></tr>");
            }
            sb.Append("</table>");

            int passed = a.Count(Severity.Pass);
            sb.Append("<p style=\"margin-top:18px;color:#6B7280;font-size:12px\">").Append(passed).Append(" automated checks passed. ")
              .Append("The full report is attached: <b>").Append(J.HtmlEncode(pdfName)).Append("</b>.<br>Generated by Polarnite Server Audit Tool (collector ")
              .Append(J.HtmlEncode(a.CollectorVersion)).Append(") on ").Append(J.HtmlEncode(Environment.MachineName)).Append(".<br>")
              .Append(J.HtmlEncode(Footer(a, d))).Append("</p></div>");
            return sb.ToString();
        }

        /// <summary>
        /// One machine-readable line for tools that pick the ticket up (server, month, how it was submitted, NinjaOne
        /// device id and the counts). Keep the "AUDIT-META" prefix and the key=value format stable.
        /// </summary>
        public static string Footer(AuditAnalysis a, DraftState d)
        {
            return "AUDIT-META server=" + a.ServerName + "; month=" + a.MonthKey + "; source=" + (string.IsNullOrEmpty(d.Source) ? "Manual" : d.Source) +
                   "; ninjaDeviceId=" + a.NinjaDeviceId + "; ninjaOrg=" + a.NinjaOrganization + "; critical=" + a.Count(Severity.Critical) +
                   "; warnings=" + a.Count(Severity.Warning) + "; bestPractice=" + a.Count(Severity.Info) + "; accepted=" + a.Count(Severity.Accepted) +
                   "; collector=" + a.CollectorVersion + "; app=" + BuildInfo.BuiltUtc;
        }

        private static void FindingRow(StringBuilder sb, DraftState d, Finding f)
        {
            string note = d.FindingNotes.ContainsKey(f.Key) ? d.FindingNotes[f.Key] : "";
            sb.Append("<tr><td style=\"padding:8px 10px 8px 0;border-bottom:1px solid #E5E7EB;vertical-align:top;width:96px\">").Append(Chip(Sev.Label(f.Severity), f.Severity))
              .Append("</td><td style=\"padding:8px 0;border-bottom:1px solid #E5E7EB\"><b>").Append(J.HtmlEncode(f.Title)).Append("</b>");
            if (f.IsNew) sb.Append(" ").Append(Chip("New", Severity.Info));
            if (f.Detail.Length > 0) sb.Append("<br><span style=\"color:#6B7280;font-size:13px\">").Append(J.HtmlEncode(f.Detail)).Append("</span>");
            if (f.OriginalSeverity.HasValue) sb.Append("<br><i style=\"color:#2563EB;font-size:13px\">").Append(J.HtmlEncode(f.OverrideText)).Append("</i>");
            if (!string.IsNullOrWhiteSpace(note) && note.Trim() != f.OverrideReason.Trim()) sb.Append("<br><i style=\"color:#2563EB;font-size:13px\">Technician: ").Append(J.HtmlEncode(note.Trim())).Append("</i>");
            sb.Append("</td></tr>");
        }

        public static string Text(AppSettings s, AuditAnalysis a, DraftState d, string pdfName)
        {
            var items = ManualCatalog.For(a);
            var sb = new StringBuilder();
            sb.AppendLine(s.CompanyName.ToUpperInvariant() + " MONTHLY SERVER AUDIT");
            sb.AppendLine(a.ServerName + " | " + d.Tenant + " | " + a.MonthLabel);
            sb.AppendLine("Overall: " + ReportPdf.OverallLabel(ReportPdf.Overall(a, d)) + " | Critical (ticket) " + a.Count(Severity.Critical) + " | Warnings " + a.Count(Severity.Warning) + " | Best practice " + a.Count(Severity.Info) + " | Passed " + a.Count(Severity.Pass));
            sb.AppendLine(a.OsName + (string.IsNullOrEmpty(a.OsSupportText) ? "" : " - " + a.OsSupportText));
            sb.AppendLine("Audited " + J.FormatDateTime(a.AuditTime) + " by " + d.Technician);
            if (a.PreviousAuditTime.HasValue)
                sb.AppendLine("Since the last audit (" + J.FormatDate(a.PreviousAuditTime) + "): critical " + a.PreviousCritical + " -> " + a.Count(Severity.Critical) +
                              ", warnings " + a.PreviousWarning + " -> " + a.Count(Severity.Warning) + ", " + a.Resolved.Count + " resolved, " + a.Findings.Count(f => f.IsNew) + " new");
            if (!string.IsNullOrWhiteSpace(d.Summary)) { sb.AppendLine(); sb.AppendLine("TECHNICIAN NOTES"); sb.AppendLine(d.Summary.Trim()); }
            sb.AppendLine();
            var manualIssues = items.Where(i => d.Answer(i.Id).Status == ManualCatalog.Issue && !d.Answer(i.Id).AutoSet).ToList(); // auto-filled issues already appear as findings
            foreach (Severity tier in new[] { Severity.Critical, Severity.Warning })
            {
            sb.AppendLine(tier == Severity.Critical ? "NEEDS A TICKET" : "WARNINGS (NOTED, NO TICKET)");
            var priority = a.Findings.Where(f => f.Severity == tier).ToList();
            if (priority.Count == 0 && (tier != Severity.Critical || manualIssues.Count == 0)) sb.AppendLine("  None.");
            if (tier == Severity.Critical)
                foreach (ManualItemDef item in manualIssues) sb.AppendLine("  [MANUAL CHECK] " + item.Title + " - " + d.Answer(item.Id).Notes.Trim());
            foreach (Finding f in priority)
            {
                sb.AppendLine("  [" + Sev.Label(f.Severity).ToUpperInvariant() + "] " + f.Title + (f.IsNew ? " (new)" : ""));
                if (f.Detail.Length > 0) sb.AppendLine("      " + f.Detail);
                string note;
                if (d.FindingNotes.TryGetValue(f.Key, out note) && !string.IsNullOrWhiteSpace(note)) sb.AppendLine("      Technician: " + note.Trim());
            }
            sb.AppendLine();
            }
            foreach (Finding f in a.Findings.Where(x => x.Severity == Severity.Accepted)) sb.AppendLine("  [ACCEPTED] " + f.Title + " - " + f.OverrideText);
            if (a.Count(Severity.Info) > 0)
            {
                // Listed in full in the text part so the ticket can be triaged without opening the PDF.
                sb.AppendLine();
                sb.AppendLine("BEST PRACTICE (NO TICKET)");
                foreach (Finding f in a.Findings.Where(x => x.Severity == Severity.Info))
                {
                    sb.AppendLine("  [BEST PRACTICE] " + f.Title + (f.IsNew ? " (new)" : ""));
                    if (f.Detail.Length > 0) sb.AppendLine("      " + f.Detail);
                }
                sb.AppendLine();
            }
            sb.AppendLine("MANUAL VERIFICATION");
            foreach (ManualItemDef item in items)
            {
                ManualAnswer ans = d.Answer(item.Id);
                sb.AppendLine("  [" + ans.Status + "] " + item.Title + (string.IsNullOrWhiteSpace(ans.Notes) ? "" : " - " + ans.Notes.Trim()));
            }
            sb.AppendLine();
            sb.AppendLine("Full report attached: " + pdfName);
            sb.AppendLine(Footer(a, d));
            return sb.ToString();
        }
    }

    /// <summary>The audit lifecycle shared by the GUI and the command-line modes.</summary>
    internal static class Workflow
    {
        /// <summary>Analyses a report against the last submitted audit, when one is available.</summary>
        public static AuditAnalysis Analyze(AuditReport report, AppSettings s)
        {
            AuditReport previous = null;
            try
            {
                DraftState last = DraftStore.LoadLastAnswers();
                if (last != null && !string.IsNullOrEmpty(last.ReportPath) && File.Exists(last.ReportPath) &&
                    !string.Equals(Path.GetFullPath(last.ReportPath), Path.GetFullPath(report.Path), StringComparison.OrdinalIgnoreCase))
                    previous = AuditReport.Load(last.ReportPath);
            }
            catch (Exception ex) { Log.Write("Previous audit unavailable for comparison: " + ex.Message); }
            return Analyzer.Run(report, s.ExpectedAgentList, previous);
        }

        /// <summary>
        /// Scheduled (SYSTEM) run. By default it collects, analyses and saves a draft and sends nothing.
        /// With "Submit automatically" on (Settings, or the NinjaOne field auditAutoSubmit) it submits the
        /// ticket exactly as the Submit button would, once per month.
        /// </summary>
        public static int RunScheduled()
        {
            AppSettings s;
            try { AppPaths.EnsureRoot(); s = AppSettings.Load(); }
            catch (Exception ex) { Log.Write("Scheduled audit failed: " + ex); return 1; }
            if (s.EffectiveAutoSubmit)
            {
                Log.Write("Scheduled audit starting (submit automatically is on).");
                return RunAuto(new AutoOptions { Submit = true, Source = "Scheduled" });
            }
            try
            {
                Log.Write("Scheduled audit starting.");
                AuditAnalysis a;
                DraftState d = CollectIntoDraft(s, "Scheduled", null, out a);
                DraftStore.Save(d);
                Log.Write("Scheduled audit saved as draft: " + d.ReportPath);
                return 0;
            }
            catch (Exception ex)
            {
                Log.Write("Scheduled audit failed: " + ex);
                return 1;
            }
        }

        /// <summary>
        /// Collects, adds NinjaOne data (remembered sign-in or the API key in the NinjaOne fields), analyses and
        /// returns this month's draft. A draft for the same month that hasn't been submitted keeps the technician's
        /// answers and notes; only the evidence and the automatic answers are refreshed. The draft is not saved.
        /// </summary>
        public static DraftState CollectIntoDraft(AppSettings s, string source, Action<string> progress, out AuditAnalysis a)
        {
            string report = CollectorRunner.Run(new CollectorOptions { DeepAudit = s.DeepAudit, OnlineUpdateScan = s.OnlineUpdateScan, ExternalExposureCheck = s.ExternalExposureCheck },
                progress ?? (line => { }), System.Threading.CancellationToken.None);
            PullNinjaIfRemembered(report);
            a = Analyze(AuditReport.Load(report), s);
            DraftState existing = DraftStore.Load();
            DraftState d;
            if (existing != null && !existing.IsSubmitted && existing.MonthKey == a.MonthKey)
            {
                d = existing;
                d.ReportPath = report;
                d.Source = source;
            }
            else d = DraftStore.NewDraft(report, a, s, source);
            d.ApplyAuto(a);
            CollectorRunner.PruneRuns(s.KeepRunsMonths, report);
            return d;
        }

        internal sealed class AutoOptions
        {
            public bool Submit = true;         // false = save a draft only (--draft-only)
            public bool Force;                 // submit again even if this month was already submitted
            public string SummaryFile = "";    // where the one-line summary and finding list are written (for RMM scripts)
            public string PickupDirectory = ""; // write the email as an .eml file instead of sending it (tests)
            public string Source = "Automated";
        }

        /// <summary>
        /// Unattended audit (--auto, and scheduled runs with Submit automatically on): the same collect, analyse and
        /// Submit steps the GUI uses, so the ticket, PDF, history and next month's comparison are identical to a manual
        /// submission. Overrides saved on this server apply; manual checks the evidence can't answer are sent as Not checked.
        /// Exit codes: 0 submitted (or draft saved), 1 failed, 2 skipped (already submitted this month), 3 skipped (the app is open).
        /// </summary>
        public static int RunAuto(AutoOptions o)
        {
            var summary = new StringBuilder();
            int code;
            bool first;
            using (var mutex = new System.Threading.Mutex(true, @"Global\PolarniteServerAudit", out first))
            {
                try
                {
                    if (!first)
                    {
                        // A technician has the app open; don't change the draft under them.
                        summary.AppendLine("SUMMARY | " + Environment.MachineName + " | SKIPPED | " + AppInfo.Name + " is open on this server. Close it or finish the audit there.");
                        code = 3;
                    }
                    else code = RunAutoLocked(o, summary);
                }
                catch (Exception ex)
                {
                    Log.Write("Automatic audit failed: " + ex);
                    summary.AppendLine("SUMMARY | " + Environment.MachineName + " | FAILED | " + ex.Message);
                    code = 1;
                }
                finally
                {
                    if (first) mutex.ReleaseMutex();
                }
            }
            string text = summary.ToString();
            Log.Write("Automatic audit result (exit " + code + "): " + text.Split('\n')[0].Trim());
            if (!string.IsNullOrEmpty(o.SummaryFile))
            {
                try
                {
                    string dir = Path.GetDirectoryName(Path.GetFullPath(o.SummaryFile));
                    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                    File.WriteAllText(o.SummaryFile, text, new UTF8Encoding(false));
                }
                catch (Exception ex) { Log.Write("Could not write the summary file: " + ex.Message); }
            }
            return code;
        }

        private static int RunAutoLocked(AutoOptions o, StringBuilder summary)
        {
            AppPaths.EnsureRoot();
            AppSettings s = AppSettings.Load();
            string month = DateTime.Now.ToString("yyyy-MM", CultureInfo.InvariantCulture);
            DraftState existing = DraftStore.Load();
            if (o.Submit && !o.Force && existing != null && existing.IsSubmitted && existing.MonthKey == month)
            {
                summary.AppendLine("SUMMARY | " + Environment.MachineName + " | " + existing.Tenant + " | " + month + " | SKIPPED | already submitted " +
                                   J.FormatDateTime(J.Date(existing.SubmittedAt)) + " (use --force to submit again)");
                return 2;
            }
            if (o.Submit && string.IsNullOrEmpty(o.PickupDirectory))
            {
                // Check email before spending minutes on the collector.
                var problems = s.ValidateMail();
                if (problems.Count > 0) throw new InvalidOperationException("Email is not set up: " + string.Join(" ", problems.ToArray()));
            }

            Log.Write("Automatic audit starting (" + o.Source + (o.Submit ? ", submit" : ", draft only") + (o.Force ? ", force" : "") + ").");
            AuditAnalysis a;
            DraftState d = CollectIntoDraft(s, o.Source, null, out a);
            // No technician on an unattended run; don't let "Automated audit" become the name the app pre-fills next time.
            bool autoTechnician = string.IsNullOrWhiteSpace(d.Technician);
            if (autoTechnician) d.Technician = "Automated audit";
            string keepTechnician = s.LastTechnician;
            string status;
            if (o.Submit)
            {
                string pdf = Submit(s, a, d, string.IsNullOrEmpty(o.PickupDirectory) ? null : o.PickupDirectory);
                if (autoTechnician) { s.LastTechnician = keepTechnician; s.Save(); }
                status = "SUBMITTED | " + Path.GetFileName(pdf) + " to " + d.SubmittedTo;
            }
            else
            {
                DraftStore.Save(d);
                status = "DRAFT SAVED | open the app to finish and submit";
            }

            summary.AppendLine("SUMMARY | " + a.ServerName + " | " + d.Tenant + " | " + a.MonthKey + " | " + status);
            summary.AppendLine("Overall: " + ReportPdf.OverallLabel(ReportPdf.Overall(a, d)) + " | critical " + a.Count(Severity.Critical) + " | warnings " + a.Count(Severity.Warning) +
                               " | best practice " + a.Count(Severity.Info) + " | passed " + a.Count(Severity.Pass) + " | accepted " + a.Count(Severity.Accepted) +
                               (a.NinjaDeviceId.Length > 0 ? " | NinjaOne device " + a.NinjaDeviceId : ""));
            foreach (Severity tier in new[] { Severity.Critical, Severity.Warning })
                foreach (Finding f in a.Findings.Where(x => x.Severity == tier))
                    summary.AppendLine("[" + Sev.Label(tier).ToUpperInvariant() + "] " + f.Title + (f.IsNew ? " (new)" : ""));
            foreach (ManualItemDef item in ManualCatalog.For(a))
            {
                ManualAnswer ans = d.Answer(item.Id);
                if (ans.Status == ManualCatalog.Issue) summary.AppendLine("[MANUAL ISSUE] " + item.Title + " - " + ans.Notes.Trim());
            }
            return 0;
        }

        /// <summary>Adds NinjaOne data to a report when a technician chose to remember the sign-in on this server.</summary>
        public static bool PullNinjaIfRemembered(string reportPath)
        {
            try
            {
                if (!Ninja.TryResume()) return false;
                AuditReport rep = AuditReport.Load(reportPath);
                AuditAnalysis basic = Analyzer.Run(rep, new string[0]);
                string serial = J.Str(rep.Check("MachineIdentity").Data.FirstOrDefault(x => J.Get(x, "SerialNumber") != null), "SerialNumber");
                var data = Ninja.Fetch(basic.ServerName, serial, null);
                JsonFile.Write(Ninja.SidecarPath(reportPath), data);
                Log.Write("NinjaOne data added to " + reportPath + (J.Bool(data, "Matched") == true ? "" : " (" + J.Str(data, "MatchNote") + ")"));
                return true;
            }
            catch (Exception ex) { Log.Write("NinjaOne pull failed: " + ex.Message); return false; }
        }

        /// <summary>Validates, builds the PDF, emails it and marks the draft submitted.</summary>
        public static string Submit(AppSettings s, AuditAnalysis a, DraftState d, string pickupDirectory)
        {
            // Only the email settings can stop a ticket; everything a technician fills in is optional.
            var problems = string.IsNullOrEmpty(pickupDirectory) ? s.ValidateMail() : new List<string>();
            if (problems.Count > 0) throw new InvalidOperationException("The ticket can't be emailed yet:\n\n• " + string.Join("\n• ", problems.ToArray()));
            d.FillDefaults(a);

            string submittedAt = DateTime.Now.ToString("o", CultureInfo.InvariantCulture);
            string previous = d.SubmittedAt;
            d.SubmittedAt = submittedAt; // shown on the PDF sign-off
            string pdf;
            try
            {
                pdf = TicketComposer.WritePdf(a, d, s, d.ReportPath);
                string name = Path.GetFileName(pdf);
                Mailer.Send(s, TicketComposer.Subject(s, a, d), TicketComposer.Html(s, a, d, name), TicketComposer.Text(s, a, d, name), pdf, pickupDirectory);
            }
            catch
            {
                d.SubmittedAt = previous;
                throw;
            }
            d.Status = "Submitted";
            d.SubmittedTo = string.IsNullOrEmpty(pickupDirectory) ? s.ToAddress : pickupDirectory;
            d.PdfPath = pdf;
            DraftStore.Save(d);
            DraftStore.RecordSubmission(d);
            s.LastTechnician = d.Technician;
            s.Save();
            Log.Write("Submitted " + a.ServerName + " " + a.MonthKey + " to " + d.SubmittedTo);
            return pdf;
        }
    }
}
