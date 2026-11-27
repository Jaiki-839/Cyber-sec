# CyberShield — Windows Setup Guide (for beginners)

This guide is written for someone who has **never used a terminal/command
line before** and is running **Windows**. Follow it top to bottom, in order.
Every command is something you literally type and press Enter — nothing is
assumed.

By the end, you will have a working security-scanning tool running on your
own laptop, and you'll have seen it find (fake, safe) security problems in a
sample project and in a sample log file.

---

## What is this project?

**CyberShield** is a command-line (terminal-based) tool. There is **no
website and no app window** — you type commands into a black/dark window
called a "terminal" (on Windows this is usually **PowerShell**), and it
prints colorful results back at you.

It does three things:
1. Scans a folder of code and finds security mistakes (hardcoded passwords,
   exposed API keys, unsafe code, etc.)
2. Reads a log file and detects suspicious activity (failed logins, possible
   attacks, etc.)
3. Gives everything a security score out of 100 and can generate a PDF
   report

---

## Step 0 — What you need before starting

You need two programs installed on your Windows computer:

1. **Python** (version 3.9 or newer)
2. **Git** (to download/"clone" the project)

### Check if you already have them

Open **PowerShell**:
- Click the **Start menu**, type `PowerShell`, and open **"Windows
  PowerShell"**.

In the PowerShell window, type this and press Enter:

```powershell
python --version
```

- ✅ If you see something like `Python 3.11.4` → you have Python, skip to
  checking Git below.
- ❌ If you see `python is not recognized...` or it opens the Microsoft
  Store → you need to install Python. Go to
  <https://www.python.org/downloads/> , download the latest version, and
  run the installer. **Important:** on the first installer screen, tick the
  checkbox that says **"Add Python to PATH"** before clicking Install. This
  step is the #1 reason Python setup fails on Windows, so don't skip it.

Now check Git:

```powershell
git --version
```

- ✅ If you see something like `git version 2.43.0` → you're good.
- ❌ If not recognized → go to <https://git-scm.com/download/win>, download,
  and run the installer. You can accept all the default options during
  installation.

**After installing either program, close PowerShell completely and open a
new PowerShell window** before continuing (this makes sure Windows picks up
the new programs).

---

## Step 1 — Download the project

In PowerShell, decide where you want the project folder to live — for
example your Desktop. Then run these commands one at a time:

```powershell
cd Desktop
git clone https://github.com/Jaiki-839/Cyber-sec.git
cd Cyber-sec
```

**What you should see:** Git will print a few lines like `Cloning into
'Cyber-sec'...` and finish without an error. You now have a folder called
`Cyber-sec` on your Desktop, and your PowerShell is now "inside" that
folder (you'll see the folder name in the prompt).

---

## Step 2 — Run the setup script

This single command creates an isolated Python environment and installs
everything the project needs. You only need to do this once.

```powershell
.\setup.ps1
```

**What you should see:** several lines starting with `==>` describing each
step (creating environment, installing dependencies...), finishing with:

```
Setup complete.

Next steps:
  1. .\.venv\Scripts\Activate.ps1
  2. cybershield demo
  3. cybershield --help
```

This can take **1–3 minutes** depending on your internet speed — it's
downloading a handful of Python packages. That's normal.

**Don't panic if you see a yellow/boxed message during this step** that
mentions `BuildBackendWarning` or `editable installation` with `!!` bars
around it — this is just Python's packaging tool being extra cautious. It
is **completely normal and safe to ignore**. As long as the command
eventually prints `Setup complete.` at the end, everything worked.

### If you get a red error about "running scripts is disabled on this system"

Windows blocks running `.ps1` scripts by default for security. Fix it by
running this command **once** (it only changes the setting for your own
user account, not system-wide):

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

It will ask `Do you want to change the execution policy?` — type `Y` and
press Enter. Then run `.\setup.ps1` again.

---

## Step 3 — Activate the environment (do this every time you open a new PowerShell window)

```powershell
.\.venv\Scripts\Activate.ps1
```

**What you should see:** your PowerShell prompt now starts with `(.venv)`,
like this:

```
(.venv) PS C:\Users\YourName\Desktop\Cyber-sec>
```

That `(.venv)` prefix means it worked. If you ever close PowerShell and
reopen it later, you must `cd` back into the `Cyber-sec` folder and run
this activate command again before using `cybershield`.

---

## Step 4 — Run the demo (the easiest way to see it work)

```powershell
cybershield demo
```

**What you should see:** a big ASCII-art "CYBERSHIELD" banner in color,
followed by:

1. A **codebase scan** of a bundled fake sample project — it will print a
   table of fake security problems it found (hardcoded password, exposed
   API key, debug mode on, etc.) along with a **Security Score** (expect
   something low, like `0/100`, because the sample project is deliberately
   full of mistakes) and a **Risk Level** like `POOR / AT RISK`.
2. A **log analysis** of a bundled fake log file — it will print detected
   suspicious activity like "Suspected Brute-Force Login Attempts",
   "Suspected Injection Attempt Detected", etc., again with a score.

Everything here is **fake, synthetic data** bundled with the project
specifically for this demo — nothing real is being scanned or attacked.

This single command is the best way to **show someone else** what the tool
does, since it needs no setup, no internet, and no real target.

---

## Step 5 — Try the other commands

All of these are typed while your PowerShell still shows `(.venv)` at the
start of the line (if not, redo Step 3 first).

### See all available commands
```powershell
cybershield --help
```
**Expect:** a list of commands (`scan`, `scan-url`, `analyze-logs`, `watch`,
`demo`, `report`) with short descriptions.

### Scan the bundled sample project directly (instead of via `demo`)
```powershell
cybershield scan demo\sample_project
```
**Expect:** the same codebase findings as in step 4, plus — at the end — an
interactive menu like:

```
WHAT WOULD YOU LIKE TO DO?
[1] View all security findings
[2] Explain critical/high findings using AI
[3] Ask CyberShield AI a question
[4] View recommended fixes
[5] Generate PDF report
[6] Export findings as JSON
[7] Run another scan
[8] Exit
```
Type a number (e.g. `5`) and press Enter to try that option. Option `5`
(Generate PDF report) is a good one to try — it will save a PDF file inside
the `reports` folder. Type `8` to exit when you're done exploring.

### Analyze the bundled sample log file directly
```powershell
cybershield analyze-logs demo\sample_logs\access.log
```
**Expect:** the suspicious-activity table from step 4, plus the same
interactive menu.

### Scan your own project folder
```powershell
cybershield scan "C:\path\to\some\other\project"
```
Replace the path with any folder on your computer that contains code you
want to check (for example a project from one of your own college
assignments). **This only reads files — it never changes or deletes
anything in the folder.**

### Scan a website (only one you own or are allowed to test!)
```powershell
cybershield scan-url https://localhost:3000
```
It will ask you to confirm you're authorized before doing anything — type
`y` to continue. This performs only safe, read-only checks (missing
security headers, HTTPS/TLS status) — **never** an actual attack.

---

## Step 6 — (Optional) Turn on the AI assistant

By default the AI assistant is **off**, and everything above still works
perfectly without it. If you want the AI to explain findings in plain
English, you need a free/paid API key from OpenRouter:

1. Go to <https://openrouter.ai/keys> and create an account + API key.
2. In the `Cyber-sec` folder, open the file named `.env` in Notepad:
   ```powershell
   notepad .env
   ```
3. Find the line `OPENROUTER_API_KEY=` and paste your key right after the
   `=` sign, with no spaces, e.g.:
   ```
   OPENROUTER_API_KEY=sk-or-xxxxxxxxxxxxxxxxxxxx
   OPENROUTER_MODEL=openai/gpt-4o-mini
   ```
4. Save the file (Ctrl+S) and close Notepad.
5. Run a scan again (e.g. `cybershield scan demo\sample_project`) and choose
   option `2` or `3` from the menu — now the AI will actually respond.

If you skip this step entirely, choosing option `2` or `3` will just print
a friendly message saying AI is not configured — it will **not** crash.

---

## Step 7 — Run the automated tests (optional, shows the code is correct)

```powershell
pytest tests/ -q
```
**Expect:** a line of dots (one per test) and finally `28 passed in 0.XXs`
with no red `FAILED` lines.

---

## Quick command cheat-sheet

| You type | What happens |
|---|---|
| `cd Desktop\Cyber-sec` | Go into the project folder |
| `.\.venv\Scripts\Activate.ps1` | Activate the environment (needed every new window) |
| `cybershield demo` | Full automatic demonstration, no setup needed |
| `cybershield --help` | List all commands |
| `cybershield scan demo\sample_project` | Scan the bundled fake vulnerable project |
| `cybershield analyze-logs demo\sample_logs\access.log` | Analyze the bundled fake log file |
| `cybershield scan "C:\your\folder"` | Scan any real project folder you choose |
| `pytest tests/ -q` | Run the automated test suite |

---

## Troubleshooting

**"python is not recognized as an internal or external command"**
Python isn't installed or wasn't added to PATH. Reinstall Python from
python.org and make sure to tick "Add Python to PATH" during install, then
close and reopen PowerShell.

**"cybershield is not recognized as a cmdlet..."**
You forgot to activate the environment. Run
`.\.venv\Scripts\Activate.ps1` again (you should see `(.venv)` appear at
the start of your prompt).

**PowerShell says running scripts is disabled**
See the fix under Step 2 above
(`Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`).

**Nothing happens / window closes instantly when double-clicking setup.ps1**
Don't double-click the file — double-clicking runs it in a window that
closes immediately. Instead, open PowerShell yourself, `cd` into the
`Cyber-sec` folder, and type `.\setup.ps1` there.

**Antivirus / Windows Defender flags the scan**
CyberShield only *reads* files on your disk to look for security mistakes
— it never modifies, deletes, or sends your code anywhere (except small,
redacted finding summaries if you explicitly turn on the AI assistant).
This is expected, safe behavior for a security-scanning tool.

---

## Safety note

This is a college-project prototype. The "security score" is a simple
heuristic, not a professional guarantee. Only use `scan-url` against
websites you own or have explicit permission to test — never scan a site
that isn't yours.
