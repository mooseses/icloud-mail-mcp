# Operating rules for agents

The following rules apply to every agent that works on this repository or operates the server on behalf of its owner.

- Only the server container logs in to iCloud with the app-specific password. No agent logs in to the account from another machine, and no agent reads, prints or copies the password from `.env`.
- When `account_status` reports the state `paused` or `failing` under `login`, no agent attempts further logins until the owner has examined the app-specific password.
- Messages are sent, drafts are saved and mail is deleted only at the explicit request of the owner for the message concerned.
- Changes to `.env`, to the container and to the network configuration belong to the owner.
