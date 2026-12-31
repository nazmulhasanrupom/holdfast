# Holdfast

A server manager with backups.

Add your servers by SSH and see what is on them.
Back up folders, Docker volumes and databases, now or on a schedule.
Backups go to Google Drive, or stay on this app's disk.
Check a server or your website for security weak points.

## Start

    docker compose up -d --build

Open `http://<server>:8080`.

Create the admin at once. The first visitor gets to create it.

## HTTPS with a domain

Google needs HTTPS, so you need a domain to use Google Drive.
Point the domain at the server, then use Caddy with this Caddyfile:

    manager.example.com {
        encode gzip
        reverse_proxy localhost:8080
    }

Then open Settings and set the App URL to `https://manager.example.com`.

If Caddy runs on the same host, close port 8080 to the outside.
In `docker-compose.override.yml`, change the port line to `"127.0.0.1:8080:8080"` and start again.

## Coolify

Coolify has its own proxy and HTTPS, so you do not need Caddy or an open port.

1. Add this repository as an application with the build pack "Docker Compose".
2. Set the domain of the service `server-manager` to `https://manager.example.com:8080`.
   The `:8080` tells Coolify the port inside the container. You open the site without it.
3. Deploy, open `https://manager.example.com`, and create the admin at once.

Both services, `server-manager` and `scanner`, come from `docker-compose.yml`.
Only `server-manager` gets a domain. Never give `scanner` a domain or a port.

Coolify makes three volumes: `server-manager-data`, `server-manager-scanner` and `server-manager-trivy`.

The first deploy takes several minutes: the scanner image downloads and checks its tools.
To update, deploy again.

## Google Drive setup

Open a server, then its Google Drive page. It shows the redirect URI.

1. Open https://console.cloud.google.com/ and create a project.
2. Enable the Google Drive API.
3. Set up the consent screen as External. Publish it, so it says "In production".
   In "Testing" mode Google ends access after 7 days.
4. Create an OAuth client of type Web application.
5. Add the redirect URI from the app page to that client.
6. Copy the client ID and secret into the app and save.
7. Generate the Google link. Open it yourself, or send it to the owner of the Drive.

The link works one time and ends in 7 days.
Each server has its own Drive connection.

## Messages

The app can send you an email when a scheduled backup fails or is only partly done,
and when Google access of a server ends. It uses one Google account: your own.
Client Drive links still ask only for access to files made by this app.

1. Save the Google client ID and secret (see Google Drive setup).
2. In the same Google project, enable the Gmail API.
3. Add the scope `https://www.googleapis.com/auth/gmail.send` to the consent screen.
4. Open Settings. In "Messages", press "Connect Google for messages". No new redirect URI is needed.
5. Google warns that the app is "not verified". That is normal for your own app:
   choose Advanced, then continue. Only you see this warning, not your clients.
6. Enter the address under "Send messages to", save, and send a test message.

The same problem of a server is sent at most once in 24 hours.
Manual backups and restores send nothing.

A scheduled security check sends at most one message, and only when it failed, found a
critical or high problem that the check before did not have, or got a worse grade. The first
check of a target sends one when it has a critical or high problem. Only tools that ran to
their end are compared. The message holds the name of the target, the grades, the numbers of
findings and a link; never what was found. Checks you start by hand send nothing.
A message that cannot be sent is tried again for 24 hours.
Once a day the app checks that each Google access still works.

## What a backup holds

One `.tar.gz` file with the folders, Docker volumes and databases you ticked.
Folders keep their full path, without the first `/`.
Databases are `.sql` files in `databases/`.

To unpack one, use an empty folder:

    mkdir restore
    tar -xzf backup.tar.gz -C restore

Check the status of each backup. "Details" lists anything that was left out.

### Retry

A failed or partly done backup has a Retry button. Its text says what it does.

- "Retry missing part" makes a small new backup of only the items that are not in the first one,
  such as a database that needed a login. Save the login first.
  When everything is there, the first backup shows "Done in 2 parts" (or more).
  To get everything back, restore the first backup and each part. Each restore page names the others.
- "Retry whole backup" makes the whole backup again. This is for a failed backup, or when something
  inside a folder could not be read.

A backup that was cut off starts again from zero: an archive is one stream, so it cannot be continued.
A restore has its own Retry: see [Retry a restore](#retry-a-restore).

### The check before a backup

The top of the Backups page says whether a backup of what you saved would work.
The check only reads. It uses one temporary folder in `/var/tmp` and removes it.
When a login without root cannot write there, the folder is in the home folder, outside every website.
It runs after you save, on "Check now", and when the page opens and the last result is older than a day.
For each database it makes a test copy of the structure only, and throws it away.
"Back up now" still works when there are problems. What is listed as missing is not in the backup.

### Database logins

When a database asks for a password, enter the login on its line.
Holdfast tests it first and stores it encrypted. It is never shown again.
It goes to the server over SSH input, not on a command line.

For MySQL or MariaDB on the server, backup and restore try these, in this order:

1. The login saved in Holdfast.
2. No password, as the server itself allows.
3. `/root/.my.cnf`
4. `/etc/mysql/debian.cnf`
5. Password files of hosting panels, as root only:
   `/etc/psa/.psa.shadow`, `/usr/local/directadmin/conf/my.cnf`, `/etc/cyberpanel/mysqlPassword`,
   `/usr/local/hestia/conf/mysql.conf`, `/usr/local/vesta/conf/mysql.conf`, `/root/.digitalocean_password`

A password found in such a file is used on the spot. It is not copied to Holdfast and not shown.
A database in a container gets the saved login first, then the login in the container's settings.
Holdfast never resets a database password and never restarts a database.

## Restore

Open a server, then Backups, then "Restore" beside a backup.
Only restore files that you trust. A backup can change everything on the server.

"Put everything back as it was" is the easy way.
Press "Check this server" to see the plan, then type the server name.
The app does this:

- Files go back to their place. The SSH keys that log in now stay, so the app can still get in.
- On another machine, `/etc` goes into `/var/restore-<time>/etc` instead.
  Copy from there only what you need.
- Volumes go back. A database volume that has a database copy is left out.
- Docker Compose projects that ran are started, and their databases are imported.
- At the end it lists the containers that do not run.

You can pick another server under "Restore to server".

"Choose the items yourself" lets you tick what to put back.

- "Into a new folder" unpacks into a new or empty folder on the server.
  Databases arrive there as `.sql` files. Nothing else changes.
- "Back to the original place" replaces the files in the backup. Other files stay.
  Databases are replaced completely, so newer data in them is lost.
  A database of a site on shared hosting is different: see below.
  Containers that use a chosen volume stop for a short time.
  The volume of a running or stopped database container is not overwritten:
  restore the database itself instead.
  A database can only go back into a container or server that already runs there.

Make a fresh backup first. Restoring `/etc` onto a different machine can break its network or login.
On shared hosting only sites are restored: see [Shared hosting](#shared-hosting-siteground).

### Database users

A backup of a whole MySQL or MariaDB saves its database users beside the dump, with their rights
and password hashes, so the same passwords work after a restore. A restore in place puts them back
and checks them. A missing user or right makes it "Partly done", with the name in "Details".

- Never saved, changed or restored: `root`, `mysql`, `mariadb.sys`, `mysql.sys`, `mysql.session`,
  `mysql.infoschema`, `debian-sys-maint`, `healthcheck`, `PUBLIC` and anonymous users.
- A user that is on the server already is kept, with its password and rights there. To replace it,
  tick it on the restore page. The user that Holdfast logs in with is always kept.
- A restore of some databases brings only the users with rights on them.
- A login that cannot read the user list saves only its own user. "Backup check" says so.
  Add the root login to save all of them.
- Older backups hold no database users. The data comes back, and you create the users by hand.
- Other contents of the `mysql` database are not restored, such as time zone tables.

### Retry a restore

A failed or partly done restore has a Retry button in the list of restores.
It opens the restore page with the same choice, and only what did not come back is ticked.
Holdfast notes each folder, volume and database that came back whole, also when the connection is lost.
When it is not sure about an item, the item is restored again.

- A database that came back whole is not ticked again, so newer data in it stays.
- The whole backup file is sent to the server again.
- The server name is typed again, as for any restore over a live server.
- "Into a new folder" gets another new folder. A move asks for a typed database password again.
- When a retry gets the rest back, the first restore shows "Done after retry".
- For a restore from before this version it is not known what came back, so everything is ticked.

## Shared hosting (SiteGround)

Holdfast also works with an account on shared hosting: SSH, but no root and no Docker.

### Connect

1. In SiteGround, open Site Tools, then Devs, then SSH Keys Manager. Create a key.
2. Copy its private key, and note the host name, the user name and the passphrase you chose.
3. In Holdfast, add a server with that host and user, port `18765`, "Private key" and the passphrase.

For a server that was added before an update of Holdfast, press "Refresh" once.

### What is backed up

- The folder of each website, and its `wp-config.php` when that is one level higher.
- The database of each WordPress site. Its login is read from `wp-config.php` each time.
  The file is read as text and never run. The password is not saved.

The sites and their databases are ticked to begin with. System folders are not.
Use "Add a database by hand" for another kind of site, and when `wp-config.php` holds no plain password.
A database user without the right to read a stored routine gets a dump without the routines.

### Restore to the same place

Files go back, and the database goes into the one named in `wp-config.php` after that.
Only the tables in the backup are replaced. Other tables stay, and the result names them.
Some MySQL servers let only their administrator make triggers and stored functions.
When the backup holds some, the restore says so and changes nothing.

### Move a site

On the restore page, open "Move a site to another place". Pick the server, the site folder there
and its database: the one in the `wp-config.php` that is there, or one that you type.
Only the four `DB_` lines of `wp-config.php` are changed. The address of the site stays the same,
so change it in WordPress, or point the domain to the new place.
A database cannot always go to an older or another kind of database server. The result then says why.

### Not covered

Emails, DNS records, SSL certificates and cron jobs. Set these up in Site Tools.

### Security check on shared hosting

Other customers use the same server, so the server itself cannot be checked, only your sites.
A site is offered when the name of its folder is a domain name. Only the website, HTTPS, deep
website and WordPress checks run (see [WordPress break-in check](#wordpress-break-in-check)). A site behind
a CDN points to another address, so it needs the permission box.
For a typed address on the same server, the port scan is left out.

## Undo a restore

"Make a safety backup first" is ticked for "Put everything back" and for "Back to the original place".
The app first saves what the restore will overwrite, on the target server.
This needs time and space. If it does not work, nothing is restored: untick it to restore anyway.
Under "Restores", press "Undo" to put that back. Files that the restore added stay.
The last 3 safety backups of a server are kept.

## Old backups

On the Backups page, under "Keep", old backups are deleted by themselves. The default keeps the last 7.
Older backups are deleted for good, also in Google Drive. Imported backups are never deleted.
This happens only after a new backup that is done, never after a failed or partly done one.
A backup and its retry parts count as one and are deleted together. A part never counts by itself.
A server that had backups before this feature came starts with it off.

## Import

Use the Import page for backups that are not in the list:
files you downloaded, or files and folders in Google Drive.
Google only shows the app what the app made, with the same client ID and the same account.

Large files are sent in pieces of 8 MiB.
A proxy such as nginx needs `client_max_body_size 10m;`.

## Backup password

Set it under Settings, "Backup password". New backups are then locked (encrypted) inside the app,
before they go to the app's disk or to Google Drive. Their names end with `.tar.gz.age`.
Backups made before stay as they are.

The password cannot be recovered. Without it nobody can open a locked backup, also not you.
Write it down and keep it outside this app.

After a change, older backups still open: the app keeps the old passwords, encrypted.
"Download" gives the opened `.tar.gz`. "Download locked file" gives the `.age` file as it is.
The Import page asks for the password of a locked file that no known password opens.

A locked file also opens without the app, with [age](https://age-encryption.org):

    age -d -o backup.tar.gz <file>.age

Then unpack `backup.tar.gz`.

## Security check

"Security check" scans a server you added, or a website, and gives a grade from A to F,
the findings, their evidence and how to fix them.

It only looks. It changes, installs, restarts and deletes nothing on what it checks.

### What can be checked

- A server you added.
- A site name found on such a server.
- A web address that you type.

On shared hosting only the sites can be checked:
see [Security check on shared hosting](#security-check-on-shared-hosting).

Only that exact host is checked, at one IP address that is fixed at the start.
No subdomains, no IP ranges. A redirect to another host is reported, not followed.

For a typed address, and for a site name that does not point to the server, you must tick
"I own this site or have written permission to test it." Who ticked it, and when, is saved.
A typed address cannot be a private or loopback address. Checking a system without permission
can be against the law.

### Tools

| Tool | What it finds | Needs an added server |
| --- | --- | --- |
| Web checks, nuclei, Nikto | Public secret files, missing headers, known web mistakes | No |
| testssl.sh | Weak HTTPS and certificate problems | No |
| Port scan (nmap) | Open ports, databases open to the network | No |
| ZAP (off unless ticked, slow) | More web problems, from the pages it follows | No |
| ssh-audit | Weak SSH settings | Yes |
| Lynis | Weak server settings | Yes |
| Trivy | Programs with known holes | Yes |
| WordPress break-in check | PHP files in uploads, changed files, known holes, new administrators, forms that take files | Yes, or one of its sites |

"Needs an added server" means the server itself is picked, not one of its sites.
The WordPress check also runs for one site of a server.

### Speed and time

Gentle sends at most 5 requests a second to the target, Normal at most 15.
There is nothing faster.

A check of a small site with all tools took about 6 minutes at Normal. With Gentle, count on 15 to 20.
A larger site takes longer. A tool that runs out of its time keeps what it found, and the check is
marked partly done. The very first check also downloads Trivy's list.

One check per target runs at a time, and two checks in all. More wait their turn.
A check stops after 30 minutes, or 45 with ZAP. You can cancel it at any time.

The WordPress check has 12 minutes in all. What did not fit is listed under "Not checked".

Nikto sends about 1200 requests, one at a time: about 4 minutes at Gentle, and up to 10 when the site takes 0.4 seconds or more for each answer. The "Not checked" list of a check names everything that was not looked at.

### The grade

Each check starts at 100 points. A critical finding takes off 25, high 12, medium 5 and low 1.
The same problem found by two tools counts once.
One kind of problem takes off at most 40 points (server settings at most 15,
known holes in programs and signs of a break-in at most 60).

A is 90 or more, B 80, C 65, D 50, below that F.
With a critical finding open the grade is D at best. With a high one it is B at best.

A tool that failed or was skipped adds no findings. Look at the list of tools on the page
before you trust a grade.

### Repeat and mails

Under "Repeat this check" on a result, choose daily, weekly or monthly.
It runs with the tools and speed of the last start.
A mail is sent only when it failed, found a new critical or high problem, or got a worse grade.
See "Messages". The card "Since the last check" compares only tools that ran to their end both times.

### Report

A result can be downloaded as HTML or JSON, and the fix list can be copied.
The report holds the evidence. Share it only with people who may fix the problems.
Passwords and keys found in files are masked, and the evidence is stored encrypted.

### What it reads on the server

"Server settings", "Known holes in programs" and the "WordPress break-in check" use the saved SSH
login, with sudo if needed (never on shared hosting).

- Lynis runs from a temporary folder in `/var/tmp`, which is removed after the check.
- For Trivy the app reads the lists of installed packages: of the system, of running containers,
  and lock files of apps such as `package-lock.json`. It never reads `.env` or other secret files.
- The WordPress check: see [WordPress break-in check](#wordpress-break-in-check).

### What it does not do

It does not attack, guess passwords or flood. It does not fix anything by itself.
A good grade is not a promise that nothing is wrong.

### WordPress break-in check

It looks for signs that a WordPress site was broken into, and for ways in. It only reads: no PHP and
no other code of a site is run, and nothing is changed. The database is read with `SELECT` in a
read-only transaction.

What it reads, for each WordPress site it finds:

- Names, sizes, dates and SHA-256 of PHP files in the uploads folder.
- The settings of nginx (would it run such a file?) and the web logs of the last 7 days.
- The version of WordPress, and the name and version of every plugin and theme, paid ones too.
- SHA-256 or MD5 of the files of WordPress and of free plugins, compared with the official lists.
- From `wp-config.php`: the database login, the table prefix and the settings that move folders.
  A login you saved in Holdfast for the site goes first. The password is put into a file that only
  this login can read, in a temporary folder that is removed after the check.
- From the database: the number, login name and date of each administrator, and the published
  Elementor forms that have an upload field.

What it never keeps or shows: passwords, keys, mail addresses (of a login name that is one, only
two letters), form entries, contents of files and lines of logs.

The first check of a site lists its administrators. Later checks report a new one, and an account
that became one, again and again until you press "I know this account" on the finding. When a check
points to a break-in, the result and the report say what to do now. When it finds nothing, that is
not a proof: read "Not checked".

What leaves Holdfast:

- To wordpress.org, for the official lists: the folder names and versions of plugins, and the
  version and language of WordPress. No name of your site.
- From wordfence.com the list of known holes is downloaded whole, with your key, at most once a day.
  It is compared here.

The key is free: make an account at wordfence.com, create an API key under "Integrations", and paste
it under Settings, "WordPress holes list". Without a key only a few well-known holes are looked for.
Known holes from this list: Wordfence Intelligence; each finding from it names the source and its
copyright.

On shared hosting there is no root, so only your own site folders, their databases and the logs
beside them are read. The settings of the web server often cannot be read there.

It cannot see:

- Harmful code or content inside the database, and roles that you or a plugin made with the rights
  of an administrator.
- Changes to paid plugins and to themes, which have no official list.
- Cron jobs, of the server or of WordPress.
- Upload fields of other form plugins.

### fail2ban

A firewall such as fail2ban may block the address of Holdfast after many requests.
Backups over SSH then fail for a while. Before the first check, add that address to `ignoreip`
in `/etc/fail2ban/jail.local` on the server:

    [DEFAULT]
    ignoreip = 127.0.0.1/8 ::1 <address of Holdfast>

Then run `sudo fail2ban-client reload`.

## The scanner container

The scan tools run in a second container, `server-manager-scanner`. It is kept apart because the
tools read data from servers that you cannot trust. It cannot see the app's data or saved passwords.

Never publish its port (8090). The app reaches it inside Docker.

- Disk: the image is about 0.9 GB. Trivy's list of known holes is about 2 GB,
  and about 4 GB for a short time while it updates. It is downloaded at most once a day.
- Memory: at most 2 GB.

When it does not run, the app works as usual. A check then runs only the built-in web checks,
and the other tools show as skipped. It is used again as soon as it runs.

### Licenses of the bundled tools

- [nmap](https://nmap.org/npsl/): Nmap Public Source License
- [nuclei](https://github.com/projectdiscovery/nuclei): MIT
- [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates): MIT
- [testssl.sh](https://github.com/testssl/testssl.sh): GPL 2.0
- [Nikto](https://cirt.net/Nikto-Licensing): GPL 3.0 for the code. Its database files have their own terms,
  so do not pass the scanner image on to others.
- [ssh-audit](https://github.com/jtesta/ssh-audit): MIT
- [Lynis](https://github.com/CISOfy/lynis): GPL 3.0
- [Trivy](https://github.com/aquasecurity/trivy): Apache 2.0
- [ZAP](https://github.com/zaproxy/zaproxy): Apache 2.0

## If this app or a server is lost

Keep the Google client ID and client secret in a safe place.
Keep the backup password in a safe place too.
You need the same Google project to see the backups again.
Without it, download the files in Google Drive and upload them on the Import page.

1. Install the app.
2. Add the new server.
3. Open its Google Drive page, save the client ID and secret, and connect the same Google account.
4. Open its Backups page. Under "Older backups found in this Google Drive",
   press "Restore to this server".
5. Check the plan, type the server name, and press "Put everything back".

Only backups in Google Drive survive the loss of the app. Backups on the app's disk are lost with it.

Not put back by the app:

- Docker and Docker Compose. Install them first.
- Containers started without Compose. The notes say which to start by hand.
  Then restore their databases.
- Users. The notes say which to create, with which uid.
- Installed packages and programs outside the chosen folders.
- Network, disk and login settings of the old machine. They are in the side folder.

## Where your data lives

The Docker containers, the volumes and the files inside a backup use the name `server-manager`.
Do not rename them: the app needs these names to find your data and old backups.

Everything is in the Docker volume `server-manager-data`, at `/data` in the container:

- `app.db`: accounts, servers, settings and history.
- `secret.key`: the key for the saved passwords and tokens.
- `server-manager-backups/`: backups kept on the app's disk.

The scanner has two more volumes: `server-manager-scanner` (the token the app uses to talk to it)
and `server-manager-trivy` (the list of known holes). Both are made again by themselves.
Only `server-manager-data` needs a backup.

Keep `app.db` and `secret.key` together. Copy both, or neither.
Without `secret.key` the saved passwords cannot be read.
`docker compose down -v` deletes the volumes, so do not use `-v`.

## Update

Get the new files, then run:

    docker compose up -d --build

The first build of the scanner takes several minutes. Later ones reuse what did not change.

## Run tests

    npm install
    npm test

Needs Node 22.13 or newer. Some tests need Docker, and are skipped without it.
With Docker they take about 2 to 3 minutes, and longer the first time, when the test images are built.
