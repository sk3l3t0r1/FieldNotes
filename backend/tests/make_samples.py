"""Generate realistic sample logs used by the tests and for demoing the UI.

    python tests/make_samples.py  ->  writes tests/samples/...
"""
from __future__ import annotations

from pathlib import Path

OUT = Path(__file__).parent / "samples"
ESC = "\x1b"
B = f"{ESC}[1;34m"
R = f"{ESC}[0m"


def kali_prompt(cwd: str = "~", ts: str | None = None) -> str:
    # zsh PROMPT_SP junk + two-line Kali prompt with colours and bracketed paste
    junk = f"{ESC}[1m{ESC}[7m%{ESC}[27m{ESC}[1m{ESC}[0m" + " " * 99 + "\r \r"
    tspart = f"-[{ts}]" if ts else ""
    top = f"{ESC}]0;kali@kali: {cwd}\x07{B}┌──({ESC}[1;31mkali㉿kali{B})-[{ESC}[0;1m{cwd}{B}]{tspart}{R}\r\n"
    bot = f"{B}└─{ESC}[1;31m${R} {ESC}[?2004h"
    return junk + top + bot


def typed(cmd: str) -> str:
    # simulate typing with a typo and backspaces + zsh-autosuggestions redraw
    out = ""
    if len(cmd) > 6:
        out += cmd[:3] + "x\b \b" + cmd[3:]
    else:
        out += cmd
    out += f"{ESC}[K" + f"{ESC}[?2004l\r\r\n"
    return out


def winrm_prompt(cwd: str) -> str:
    return f"{ESC}[0;31m*Evil-WinRM*{ESC}[0m{ESC}[0;1;33m PS {ESC}[0m{cwd}> "


NMAP = """Starting Nmap 7.94SVN ( https://nmap.org ) at 2026-12-08 09:15 EST
Nmap scan report for dc01.corp.local (10.10.20.10)
Host is up (0.00041s latency).
Not shown: 988 filtered tcp ports (no-response)
PORT     STATE SERVICE       VERSION
53/tcp   open  domain        Simple DNS Plus
88/tcp   open  kerberos-sec  Microsoft Windows Kerberos (server time: 2026-12-08 14:15:31Z)
135/tcp  open  msrpc         Microsoft Windows RPC
389/tcp  open  ldap          Microsoft Windows Active Directory LDAP (Domain: corp.local0., Site: Default-First-Site-Name)
445/tcp  open  microsoft-ds?
3389/tcp open  ms-wbt-server Microsoft Terminal Services
MAC Address: 00:50:56:A1:10:10 (VMware)
Service Info: Host: DC01; OS: Windows; CPE: cpe:/o:microsoft:windows

Host script results:
| smb-os-discovery:
|   OS: Windows Server 2019 Standard 17763 (Windows Server 2019 Standard 6.3)
|   Computer name: DC01
|   NetBIOS computer name: DC01\\x00
|   Domain name: corp.local
|   FQDN: DC01.corp.local
|_  System time: 2026-12-08T09:15:40-05:00

Nmap scan report for 10.10.20.15
Host is up (0.00052s latency).
Not shown: 995 closed tcp ports (reset)
PORT     STATE SERVICE       VERSION
135/tcp  open  msrpc         Microsoft Windows RPC
445/tcp  open  microsoft-ds?
5985/tcp open  http          Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)
MAC Address: 00:50:56:A1:10:15 (VMware)

Nmap scan report for web01.corp.local (10.10.20.30)
Host is up (0.00060s latency).
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)
80/tcp open  http    nginx 1.18.0 (Ubuntu)
MAC Address: 00:50:56:A1:10:30 (VMware)
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel

Nmap done: 256 IP addresses (3 hosts up) scanned in 41.22 seconds"""

NXC = f"""{ESC}[1;34mSMB{ESC}[0m         10.10.20.10     445    DC01             [*] Windows Server 2019 Build 17763 x64 (name:DC01) (domain:corp.local) (signing:True) (SMBv1:False)
{ESC}[1;34mSMB{ESC}[0m         10.10.20.15     445    WS01             [*] Windows 10 / Server 2019 Build 19045 x64 (name:WS01) (domain:corp.local) (signing:False) (SMBv1:False)
{ESC}[1;34mSMB{ESC}[0m         10.10.20.10     445    DC01             [+] corp.local\\jdoe:Summer2026!
{ESC}[1;34mSMB{ESC}[0m         10.10.20.15     445    WS01             [+] corp.local\\jdoe:Summer2026! {ESC}[1;33m(Pwn3d!){ESC}[0m"""

IPCONFIG = """
Windows IP Configuration

   Host Name . . . . . . . . . . . . : WS01
   Primary Dns Suffix  . . . . . . . : corp.local
   Node Type . . . . . . . . . . . . : Hybrid
   IP Routing Enabled. . . . . . . . : No
   WINS Proxy Enabled. . . . . . . . : No
   DNS Suffix Search List. . . . . . : corp.local

Ethernet adapter Ethernet0:

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : vmxnet3 Ethernet Adapter
   Physical Address. . . . . . . . . : 00-50-56-A1-10-15
   DHCP Enabled. . . . . . . . . . . : No
   Autoconfiguration Enabled . . . . : Yes
   Link-local IPv6 Address . . . . . : fe80::1d2c:9a1b:3f4e:5a6b%6(Preferred)
   IPv4 Address. . . . . . . . . . . : 10.10.20.15(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 10.10.20.1
   DNS Servers . . . . . . . . . . . : 10.10.20.10
                                       10.10.20.11
   NetBIOS over Tcpip. . . . . . . . : Enabled
"""

SYSTEMINFO = """
Host Name:                 WS01
OS Name:                   Microsoft Windows 10 Enterprise
OS Version:                10.0.19045 N/A Build 19045
OS Manufacturer:           Microsoft Corporation
OS Configuration:          Member Workstation
OS Build Type:             Multiprocessor Free
Registered Owner:          IT
Original Install Date:     3/14/2025, 10:12:44 AM
System Boot Time:          12/1/2026, 7:02:11 AM
System Manufacturer:       VMware, Inc.
System Model:              VMware7,1
System Type:               x64-based PC
Domain:                    corp.local
Logon Server:              \\\\DC01
Hotfix(s):                 3 Hotfix(s) Installed.
                           [01]: KB5031988
                           [02]: KB5032189
                           [03]: KB5032907
Network Card(s):           1 NIC(s) Installed.
                           [01]: vmxnet3 Ethernet Adapter
                                 Connection Name: Ethernet0
                                 DHCP Enabled:    No
                                 IP address(es)
                                 [01]: 10.10.20.15
                                 [02]: fe80::1d2c:9a1b:3f4e:5a6b
"""

TASKLIST = """
Image Name                     PID Session Name        Session#    Mem Usage
========================= ======== ================ =========== ============
System Idle Process              0 Services                   0          8 K
System                           4 Services                   0        144 K
smss.exe                       348 Services                   0      1,176 K
csrss.exe                      452 Services                   0      5,404 K
lsass.exe                      632 Services                   0     18,952 K
MsMpEng.exe                   2780 Services                   0    212,488 K
explorer.exe                  4120 Console                    1     98,412 K
OUTLOOK.EXE                   6624 Console                    1    188,240 K
"""

SOFTWARE_PS = """
DisplayName                                   DisplayVersion   Publisher
-----------                                   --------------   ---------
Google Chrome                                 120.0.6099.130   Google LLC
Microsoft Edge                                120.0.2210.91    Microsoft Corporation
7-Zip 23.01 (x64)                             23.01            Igor Pavlov
VMware Tools                                  12.3.0.22234872  VMware, Inc.
CrowdStrike Windows Sensor                    7.10.17706.0     CrowdStrike, Inc.
"""

UNAME = "Linux web01 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux"
OSREL = 'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION="22.04.3 LTS (Jammy Jellyfish)"\nID=ubuntu'
IPA = """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
2: ens160: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000
    link/ether 00:50:56:a1:10:30 brd ff:ff:ff:ff:ff:ff
    inet 10.10.20.30/24 brd 10.10.20.255 scope global ens160
       valid_lft forever preferred_lft forever"""
PSAUX = """USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root           1  0.0  0.3 167740 11896 ?        Ss   Dec01   0:04 /sbin/init
root         812  0.0  0.2  15432  9020 ?        Ss   Dec01   0:00 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups
www-data    1201  0.0  0.1  55280  5544 ?        S    Dec01   0:00 nginx: worker process
postgres    1307  0.0  0.7 215880 28940 ?        Ss   Dec01   0:01 /usr/lib/postgresql/14/bin/postgres -D /var/lib/postgresql/14/main"""
DPKG = """Desired=Unknown/Install/Remove/Purge/Hold
| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend
|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)
||/ Name                Version                 Architecture Description
+++-===================-=======================-============-=================================
ii  nginx               1.18.0-6ubuntu14.4      amd64        small, powerful, scalable web/proxy server
ii  openssh-server      1:8.9p1-3ubuntu0.6      amd64        secure shell (SSH) server
ii  postgresql-14       14.10-0ubuntu0.22.04.1  amd64        The World's Most Advanced Open Source Relational Database
ii  sudo                1.9.9-1ubuntu2.4        amd64        Provide limited super user privileges"""


def build_terminal() -> str:
    s = "Script started on 2026-12-08 09:14:02-05:00 [TERM=\"xterm-256color\" TTY=\"/dev/pts/1\" COLUMNS=\"200\" LINES=\"50\"]\n"
    def kp(cmd, ts, cwd="~/engagements/corp"):
        return kali_prompt(cwd, ts) + typed(cmd)
    s += kp("sudo nmap -sV -sC 10.10.20.0/24", "2026-12-08 09:15:01") + NMAP.replace("\n", "\r\n") + "\r\n"
    s += kp("nxc smb 10.10.20.10 10.10.20.15 -u jdoe -p 'Summer2026!'", "2026-12-08 09:22:40") + NXC.replace("\n", "\r\n") + "\r\n"
    s += kp("evil-winrm -i 10.10.20.15 -u jdoe -p 'Summer2026!'", "2026-12-08 09:25:12")
    s += "\r\nEvil-WinRM shell v3.5\r\n\r\nInfo: Establishing connection to remote endpoint\r\n"
    s += winrm_prompt("C:\\Users\\jdoe\\Documents") + "ipconfig /all\r\n" + IPCONFIG.replace("\n", "\r\n")
    s += winrm_prompt("C:\\Users\\jdoe\\Documents") + "systeminfo\r\n" + SYSTEMINFO.replace("\n", "\r\n")
    s += winrm_prompt("C:\\Users\\jdoe\\Documents") + "tasklist\r\n" + TASKLIST.replace("\n", "\r\n")
    s += winrm_prompt("C:\\Users\\jdoe\\Documents") + (
        "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | "
        "Select-Object DisplayName, DisplayVersion, Publisher\r\n") + SOFTWARE_PS.replace("\n", "\r\n")
    s += winrm_prompt("C:\\Users\\jdoe\\Documents") + "exit\r\n\r\nInfo: Exiting with code 0\r\n"
    s += kp("ssh -i ~/.ssh/id_ed25519 deploy@10.10.20.30", "2026-12-08 09:41:55")
    s += "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n"
    rp = "\x1b]0;deploy@web01: ~\x07\x1b[01;32mdeploy@web01\x1b[00m:\x1b[01;34m~\x1b[00m$ "
    for c, o in (("uname -a", UNAME), ("cat /etc/os-release", OSREL), ("ip a", IPA), ("ps aux", PSAUX),
                 ("dpkg -l", DPKG)):
        s += rp + c + "\r\n" + o.replace("\n", "\r\n") + "\r\n"
    s += rp + "exit\r\nlogout\r\nConnection to 10.10.20.30 closed.\r\n"
    s += kp("echo done", "2026-12-08 09:50:00") + "done\r\n"
    s += kali_prompt("~/engagements/corp", "2026-12-08 09:50:03") + "exit\r\n"
    s += "\nScript done on 2026-12-08 09:50:05-05:00 [COMMAND_EXIT_CODE=\"0\"]\n"
    return s


BEACON = """12/08 14:31:02 UTC [metadata] 203.0.113.50 <- 10.10.20.15; computer: WS01; user: jdoe *; process: rundll32.exe; pid: 7344; os: Windows; version: 10.0; build: 19045; beacon arch: x64 (x64)
12/08 14:31:02 UTC [checkin] initial beacon
12/08 14:32:10 UTC [input] <neo> sleep 5
12/08 14:32:10 UTC [task] Tasked beacon to sleep for 5s
12/08 14:32:41 UTC [input] <neo> shell whoami /groups
12/08 14:32:41 UTC [task] <T1059> Tasked beacon to run: whoami /groups
12/08 14:32:46 UTC [checkin] host called home, sent: 49 bytes
12/08 14:32:47 UTC [output]
received output:

GROUP INFORMATION
-----------------
BUILTIN\\Administrators                     Alias            S-1-5-32-544 Mandatory group, Enabled by default, Enabled group, Group owner

12/08 14:33:05 UTC [input] <neo> ps
12/08 14:33:05 UTC [task] <T1057> Tasked beacon to list processes
12/08 14:33:10 UTC [checkin] host called home, sent: 12 bytes
12/08 14:33:11 UTC [output]
[*] Process List

 PID   PPID  Name                         Arch  Session     User
 ---   ----  ----                         ----  -------     -----
 0     0     [System Process]
 4     0     System                       x64   0           NT AUTHORITY\\SYSTEM
 632   500   lsass.exe                    x64   0           NT AUTHORITY\\SYSTEM
 2780  612   MsMpEng.exe                  x64   0           NT AUTHORITY\\SYSTEM
 4120  4088  explorer.exe                 x64   1           CORP\\jdoe
 6624  4120  OUTLOOK.EXE                  x64   1           CORP\\jdoe
 7344  4120  rundll32.exe                 x64   1           CORP\\jdoe

12/08 14:35:20 UTC [input] <trinity> upload /home/trinity/tools/agent.exe
12/08 14:35:20 UTC [task] <T1105> Tasked beacon to upload /home/trinity/tools/agent.exe as agent.exe
12/08 14:35:21 UTC [indicator] file: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 73802 bytes agent.exe
12/08 14:36:00 UTC [input] <trinity> portscan 10.10.20.0/24 445,3389 arp 1024
12/08 14:36:00 UTC [task] <T1046> Tasked beacon to scan ports 445,3389 on 10.10.20.0/24
12/08 14:36:55 UTC [output]
received output:
10.10.20.10:445 (platform: 500 version: 10.0 name: DC01 domain: CORP)
10.10.20.12:445 (platform: 500 version: 10.0 name: FS01 domain: CORP)
10.10.20.12:3389
10.10.20.15:445 (platform: 500 version: 10.0 name: WS01 domain: CORP)
Scanner module is complete

12/08 14:40:12 UTC [input] <neo> jump psexec64 FS01 smb
12/08 14:40:12 UTC [task] <T1021, T1543.003, T1569.002> Tasked beacon to run windows/beacon_bind_pipe (\\\\.\\pipe\\msagent_f1) on FS01 via Service Control Manager (\\\\FS01\\ADMIN$\\a1b2c3d.exe)
12/08 14:40:20 UTC [output]
received output:
Started service a1b2c3d on FS01
"""

EVENTS = """12/08 14:20:44 UTC *** neo has joined.
12/08 14:25:10 UTC *** trinity has joined.
12/08 14:31:02 UTC *** initial beacon from jdoe *@10.10.20.15 (WS01)
12/08 14:31:30 UTC <neo> got a beacon on WS01 via the phish
12/08 14:40:25 UTC *** initial beacon from SYSTEM *@10.10.20.12 (FS01)
"""


def main() -> None:
    (OUT / "terminal").mkdir(parents=True, exist_ok=True)
    (OUT / "terminal" / "kali_2026-12-08.log").write_bytes(build_terminal().encode())
    cs = OUT / "cobaltstrike" / "logs" / "261208"
    (cs / "10.10.20.15").mkdir(parents=True, exist_ok=True)
    (cs / "10.10.20.15" / "beacon_1840286733.log").write_text(BEACON)
    (cs / "events.log").write_text(EVENTS)
    print("wrote samples to", OUT)


if __name__ == "__main__":
    main()
