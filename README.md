# Holdfast

A server manager with backups.

Add your servers by SSH and see what is on them.
Back up folders, Docker volumes and databases, now or on a schedule.
Backups go to Google Drive, or stay on this app's disk.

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

### The check before a backup

The top of the Backups page says whether a backup of what you saved would work.
The check only reads. It uses one temporary folder in `/var/tmp` and removes it.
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
  Containers that use a chosen volume stop for a short time.
  The volume of a running or stopped database container is not overwritten:
  restore the database itself instead.
  A database can only go back into a container or server that already runs there.

Make a fresh backup first. Restoring `/etc` onto a different machine can break its network or login.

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

The Docker container, the volume and the files inside a backup use the name `server-manager`.
Do not rename them: the app needs these names to find your data and old backups.

Everything is in the Docker volume `server-manager-data`, at `/data` in the container:

- `app.db`: accounts, servers, settings and history.
- `secret.key`: the key for the saved passwords and tokens.
- `server-manager-backups/`: backups kept on the app's disk.

Keep `app.db` and `secret.key` together. Copy both, or neither.
Without `secret.key` the saved passwords cannot be read.
`docker compose down -v` deletes the volume, so do not use `-v`.

## Update

Get the new files, then run:

    docker compose up -d --build

## Run tests

    npm install
    npm test

Needs Node 22.13 or newer. Some tests need Docker, and are skipped without it.
