//! Windows autostart self-heal: pure helpers for the managed scheduled task
//! and for detecting/repairing stale references to the removed
//! `~/.local/bin/herdr-mcp.exe` entry point.
//!
//! Background (issue #7): the stable Windows user entry is
//! `~/.local/bin/herdr-mcp.cmd`, which forwards to
//! `~/.config/herdr-mcp/runtime/current/herdr-mcp.exe`; there is no
//! `herdr-mcp.exe` under `.local/bin`. A hand-written self-heal script that
//! launched the removed `.exe` therefore failed every run, and the
//! single-shot Startup-folder shortcut was the only autostart path, so one
//! missed/failed logon start left the host offline until manual recovery.
//!
//! The product now registers its own self-heal scheduled task at install
//! time (which the updater reuses): an interactive-token (desktop session)
//! principal — required because the device credential lives in Windows
//! Credential Manager and is unreadable from a network/batch logon
//! (os error 1312) — with a logon trigger plus a 5-minute repetition. The
//! action runs a generated VBScript launcher hidden (no console window),
//! which invokes `runtime/current/herdr-mcp.exe service start`
//! (idempotent when the host is already healthy) and appends the exit code
//! to a log so failures are visible instead of looping silently.
//!
//! This module is portable so the XML/VBS generation and the stale
//! reference repair are unit-tested on every platform; the Windows-only
//! registration/scanning lives in `windows_service_manager`.

/// Suffix of the removed user-entry executable, in both separator styles.
const STALE_SUFFIX_BACKSLASH: &str = r".local\bin\herdr-mcp.exe";
const STALE_SUFFIX_SLASH: &str = ".local/bin/herdr-mcp.exe";
/// Replacement suffix: the managed runtime binary, relative to the same
/// parent directory that held `.local` (the user home in the supported
/// layout), preserving `Join-Path $env:USERPROFILE '...'` style scripts.
const CURRENT_SUFFIX_BACKSLASH: &str = r".config\herdr-mcp\runtime\current\herdr-mcp.exe";
const CURRENT_SUFFIX_SLASH: &str = ".config/herdr-mcp/runtime/current/herdr-mcp.exe";

/// Count stale `.local/bin/herdr-mcp.exe` references in `text`
/// (case-insensitive, either separator style).
pub fn count_stale_local_bin_exe_references(text: &str) -> usize {
    let lower = text.to_ascii_lowercase();
    lower.matches(STALE_SUFFIX_BACKSLASH).count() + lower.matches(STALE_SUFFIX_SLASH).count()
}

/// Rewrite every stale `.local/bin/herdr-mcp.exe` reference in `text` to the
/// managed `runtime/current` binary. Returns the repaired text and the
/// number of replacements. Separator style of each reference is preserved.
pub fn repair_stale_local_bin_exe_references(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut repaired = 0usize;
    loop {
        let lower = rest.to_ascii_lowercase();
        let backslash = lower.find(STALE_SUFFIX_BACKSLASH);
        let slash = lower.find(STALE_SUFFIX_SLASH);
        let (index, stale_len, replacement) = match (backslash, slash) {
            (Some(b), Some(s)) if s < b => (s, STALE_SUFFIX_SLASH.len(), CURRENT_SUFFIX_SLASH),
            (Some(b), _) => (b, STALE_SUFFIX_BACKSLASH.len(), CURRENT_SUFFIX_BACKSLASH),
            (None, Some(s)) => (s, STALE_SUFFIX_SLASH.len(), CURRENT_SUFFIX_SLASH),
            (None, None) => break,
        };
        out.push_str(&rest[..index]);
        out.push_str(replacement);
        rest = &rest[index + stale_len..];
        repaired += 1;
    }
    out.push_str(rest);
    (out, repaired)
}

/// True when `path` names a `herdr-mcp.exe` that no longer exists: a stale
/// autostart/self-heal reference that install may repair instead of
/// refusing as foreign-owned. An existing foreign binary is never stale.
pub fn is_stale_herdr_exe_path(path: &str, exists: bool) -> bool {
    if exists {
        return false;
    }
    let normalized = path.replace('/', "\\");
    let file_name = normalized.rsplit('\\').next().unwrap_or_default();
    file_name.eq_ignore_ascii_case("herdr-mcp.exe")
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// VBScript launcher run hidden by the self-heal task. It starts the host
/// via the idempotent `service start`, waits, appends one timestamped
/// exit-code line to `log_path`, and exits with the same code so Task
/// Scheduler's last-result also shows failures. The log is truncated when
/// it grows past 256 KiB so the 5-minute cadence cannot fill the disk.
pub fn selfheal_launcher_vbs(
    current_binary: &str,
    log_path: &str,
    instance_name: Option<&str>,
) -> String {
    // `--instance` is a global flag and must precede the subcommand.
    let instance_args = instance_name
        .map(|name| format!(" --instance \"{}\"", name.replace('"', "\"\"")))
        .unwrap_or_default();
    // VBScript string literals escape a quote by doubling it.
    let command = format!("\"{current_binary}\"{instance_args} service start").replace('"', "\"\"");
    let log = log_path.replace('"', "\"\"");
    format!(
        "' Generated by herdr-mcp install; do not edit. Regenerated on every install/update.\r\n\
         Set shell = CreateObject(\"WScript.Shell\")\r\n\
         Set fso = CreateObject(\"Scripting.FileSystemObject\")\r\n\
         rc = shell.Run(\"{command}\", 0, True)\r\n\
         On Error Resume Next\r\n\
         If fso.FileExists(\"{log}\") Then\r\n\
         \x20 If fso.GetFile(\"{log}\").Size > 262144 Then fso.DeleteFile \"{log}\"\r\n\
         End If\r\n\
         Set f = fso.OpenTextFile(\"{log}\", 8, True)\r\n\
         f.WriteLine Now & \" service start exit=\" & rc\r\n\
         f.Close\r\n\
         WScript.Quit rc\r\n"
    )
}

/// Task Scheduler XML for the managed self-heal task.
///
/// `user_id` must be the bare account name (e.g. `youyuyang`): a
/// `WORKGROUP\<user>` prefix fails SID mapping on standalone machines.
/// The principal is `InteractiveToken` so the host starts in the desktop
/// session where Windows Credential Manager is readable.
pub fn selfheal_task_xml(user_id: &str, launcher_path: &str) -> String {
    let user = xml_escape(user_id);
    let launcher = xml_escape(launcher_path);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n\
         <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
         \x20 <RegistrationInfo><Description>herdr-mcp host self-heal: starts the host in the interactive desktop session at logon and every 5 minutes if it is not running.</Description></RegistrationInfo>\n\
         \x20 <Triggers>\n\
         \x20   <LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger>\n\
         \x20   <TimeTrigger><Enabled>true</Enabled><StartBoundary>2020-01-01T00:00:00</StartBoundary><Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition></TimeTrigger>\n\
         \x20 </Triggers>\n\
         \x20 <Principals><Principal id=\"Author\"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>\n\
         \x20 <Settings>\n\
         \x20   <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n\
         \x20   <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n\
         \x20   <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n\
         \x20   <AllowHardTerminate>true</AllowHardTerminate>\n\
         \x20   <StartWhenAvailable>true</StartWhenAvailable>\n\
         \x20   <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n\
         \x20   <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>\n\
         \x20   <AllowStartOnDemand>true</AllowStartOnDemand>\n\
         \x20   <Enabled>true</Enabled><Hidden>true</Hidden>\n\
         \x20   <RunOnlyIfIdle>false</RunOnlyIfIdle>\n\
         \x20   <WakeToRun>false</WakeToRun>\n\
         \x20   <ExecutionTimeLimit>PT3M</ExecutionTimeLimit>\n\
         \x20   <Priority>7</Priority>\n\
         \x20 </Settings>\n\
         \x20 <Actions Context=\"Author\"><Exec><Command>wscript.exe</Command><Arguments>//B //Nologo \"{launcher}\"</Arguments></Exec></Actions>\n\
         </Task>\n"
    )
}

/// True when a `schtasks /Query /XML` dump describes our managed task:
/// it must reference the generated launcher. Used for ownership checks
/// before replacing or deleting a task with our name.
pub fn task_xml_is_managed(xml: &str, launcher_path: &str) -> bool {
    xml.to_ascii_lowercase()
        .contains(&launcher_path.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_reference_count_is_case_and_separator_insensitive() {
        let text = r"$exe = Join-Path $env:USERPROFILE '.local\bin\herdr-mcp.exe'
                    & 'C:\Users\u\.LOCAL\BIN\HERDR-MCP.EXE' service start
                    & 'C:/Users/u/.local/bin/herdr-mcp.exe' link status
                    & 'C:\Users\u\.local\bin\herdr-mcp.cmd' link status";
        assert_eq!(count_stale_local_bin_exe_references(text), 3);
        assert_eq!(count_stale_local_bin_exe_references("nothing here"), 0);
    }

    #[test]
    fn repair_rewrites_join_path_and_absolute_references() {
        let text = r"$exe = Join-Path $env:USERPROFILE '.local\bin\herdr-mcp.exe'";
        let (repaired, count) = repair_stale_local_bin_exe_references(text);
        assert_eq!(count, 1);
        assert_eq!(
            repaired,
            r"$exe = Join-Path $env:USERPROFILE '.config\herdr-mcp\runtime\current\herdr-mcp.exe'"
        );

        let text = r#"& "C:\Users\u\.local\bin\herdr-mcp.exe" service start; & 'C:/Users/u/.local/bin/herdr-mcp.exe' link status"#;
        let (repaired, count) = repair_stale_local_bin_exe_references(text);
        assert_eq!(count, 2);
        assert_eq!(
            repaired,
            r#"& "C:\Users\u\.config\herdr-mcp\runtime\current\herdr-mcp.exe" service start; & 'C:/Users/u/.config/herdr-mcp/runtime/current/herdr-mcp.exe' link status"#
        );
        // Idempotent: a repaired script has no stale references left.
        assert_eq!(count_stale_local_bin_exe_references(&repaired), 0);
    }

    #[test]
    fn stale_exe_path_requires_missing_herdr_binary() {
        assert!(is_stale_herdr_exe_path(
            r"C:\Users\u\.local\bin\herdr-mcp.exe",
            false
        ));
        assert!(is_stale_herdr_exe_path("C:/old/HERDR-MCP.EXE", false));
        assert!(!is_stale_herdr_exe_path(
            r"C:\Users\u\.local\bin\herdr-mcp.exe",
            true
        ));
        assert!(!is_stale_herdr_exe_path(r"C:\foreign\tool.exe", false));
    }

    #[test]
    fn task_xml_is_interactive_hidden_and_repeats_every_five_minutes() {
        let xml = selfheal_task_xml(
            "youyuyang",
            r"C:\Users\youyuyang\.config\herdr-mcp\runtime\windows-selfheal.vbs",
        );
        assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(xml.contains("<Interval>PT5M</Interval>"));
        assert!(xml.contains("<LogonTrigger>"));
        assert!(xml.contains("<Hidden>true</Hidden>"));
        assert!(xml.contains("<Command>wscript.exe</Command>"));
        assert!(xml.contains(
            r#"//B //Nologo "C:\Users\youyuyang\.config\herdr-mcp\runtime\windows-selfheal.vbs""#
        ));
        // The action must never point at the removed .local/bin executable.
        assert_eq!(count_stale_local_bin_exe_references(&xml), 0);
        assert!(task_xml_is_managed(
            &xml,
            r"c:\users\youyuyang\.config\herdr-mcp\runtime\windows-selfheal.vbs"
        ));
        assert!(!task_xml_is_managed(&xml, r"C:\elsewhere\other.vbs"));
    }

    #[test]
    fn launcher_runs_current_binary_hidden_and_logs_exit_code() {
        let vbs = selfheal_launcher_vbs(
            r"C:\Users\u\.config\herdr-mcp\runtime\current\herdr-mcp.exe",
            r"C:\Users\u\.config\herdr-mcp\runtime\windows-selfheal.log",
            None,
        );
        assert!(vbs.contains(
            r#"shell.Run("""C:\Users\u\.config\herdr-mcp\runtime\current\herdr-mcp.exe"" service start", 0, True)"#
        ));
        assert!(vbs.contains("service start exit="));
        assert!(vbs.contains("WScript.Quit rc"));
        assert_eq!(count_stale_local_bin_exe_references(&vbs), 0);

        let named = selfheal_launcher_vbs(r"C:\x\herdr-mcp.exe", r"C:\x\log", Some("uat"));
        assert!(named.contains(r#""" --instance ""uat"" service start"#));
    }
}
