# Backups

By hand, once a week, on the owner's computer. Free: it uses about 75 of the 50,000 free daily Firestore reads and stops itself at 10,000.

## 1. Once: reminders

Add this line to `~/.config/darknode/api-keys.txt` (the same address the Worker uses):

    HEARTBEAT_URL=https://hc-ping.com/<ping key>

Two checks at healthchecks.io watch it: `backup-reminder` emails 7 days after the last backup, `backup` alerts after 10.

## 2. Every week

    npm run backup                       # saves to ~/darknode-backups
    npm run backup -- --out /media/usb   # or somewhere else

It asks for the password, reads everything as of one moment, encrypts it in memory (scrypt, AES-256-GCM), saves only the encrypted file, and opens that file again before it says "Saved". It refuses a folder inside a git repository, and deletes backups older than 28 days from the folder it saves to.

**Keep the file and the password apart.** Copy the file to a USB drive or cloud storage. Keep the password in a password manager. Without the password nobody can open the file, including us.

The Terms promise that deleted data is gone within 30 days, so delete copies you made elsewhere after 28 days as well.

## 3. Now and then: test one

    npm run backup:test -- ~/darknode-backups/darknode-<date>.dnbak

Restores the file into the local Firebase emulator, reads it back and compares every record. Needs Java 21 or newer. It cannot reach production: it accepts only an emulator on this computer with a `demo-` project.

## What it covers

- Every Firestore record, including records under other records.
- The account list: email, name, sign-in method, verified, admin and plan claims, and password hashes. The project's hash key is not in the file. It is in Firebase console > Authentication > Users > menu > Password hash parameters, and passwords cannot be restored to a new project without it.

## What it does not cover

- **Durable Objects:** team vaults, Security Graphs, monitors and deadlines, API keys, usage limits. Cloudflare can roll each object back to any point in the last 30 days, and that is their only protection: there is no copy outside Cloudflare. Losing the Cloudflare account, or deleting the Worker's storage, would lose them.
- **Secrets** (Worker and GitHub): they can only be replaced, not read back.
- **Data only in people's browsers**, which we never had.
- **Restoring to production.** There is no command for it on purpose. If it is ever needed, write it against the actual damage and leave out accounts deleted since the backup.

Firestore delete protection is on, so the database cannot be deleted by mistake. Point-in-time recovery is off, because it needs billing.
