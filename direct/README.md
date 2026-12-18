# Direct OCI Hunter (Frankfurt)

Runs on the existing micro VM with OCI CLI's Python SDK in ~/oci-env.
Creates at most one requested A1 Flex (2 OCPU, 12 GB, 50 GB boot disk, 10 VPUs/GB,
Ubuntu 24.04 ARM platform image, public IP). No Terraform or AI API calls.

## Install

1. Disable the old GitHub Actions workflow and verify **all** existing Resource
   Manager Apply jobs have completed. Do not manually launch an A1 in parallel.
2. Run `bash direct/install.sh SUBNET_OCID IMAGE_OCID` on the micro VM.
   The installer uses the existing ~/.oci/config DEFAULT profile and exactly one
   plain public key from ~/.ssh/authorized_keys. It checks the OCI API but does
   NOT launch anything or start the service.
3. Review the read-only output. Confirm the tenancy is Always Free/home Frankfurt,
   the selected Ubuntu platform image is free eligible, and account billing and
   storage/network consumption remain within free allocations.
4. Optional: edit ~/.config/oracle-hunter/telegram.env with TELEGRAM_BOT_TOKEN,
   TELEGRAM_CHAT_ID and optionally TELEGRAM_THREAD_ID (no secrets in the repo).
5. `sudo loginctl enable-linger "$USER"`
6. `systemctl --user enable --now oracle-hunter.service`
7. `journalctl --user -u oracle-hunter.service -f`

Stop: `systemctl --user stop oracle-hunter.service`.
Status: `systemctl --user status oracle-hunter.service`.
Read-only check: `~/oci-env/bin/python ~/.local/share/oracle-hunter/hunter.py`.

## Safety

- Scans Frankfurt tenancy compartments for non-terminated A1 instances before
  every launch. Checks all boot and block volumes (200 GB ceiling), A1 core and
  memory quotas per AD, Frankfurt home region, regional public subnet and image.
- 60-second interval; only explicit "out of host capacity" switches AD.
  429, server and network errors back off up to roughly 15 minutes.
- A local flock prevents concurrent runs. The atomic state file persists the
  pending AD, token, request identity, timestamp and cooldown before the API call.
  Ambiguous failures reuse the same token and AD; at 23 hours stop rather than
  risk using an expired token. Any accepted launch (even PROVISIONING) ends search.
- Permanent success and safety-stop markers survive reboot. On unknown errors,
  stop instead of trying blindly. Read the journal if Telegram is unavailable.
- State: ~/.local/state/oracle-hunter/state.json. **Never delete or reset it
  automatically.** For a halt, inspect OCI instances, boot volumes, work requests,
  and any pending token before manually deciding to resume. Preserve state backups.
- Service does not restart on exit 0 or safety exit 2; abnormal exits are retried.
- No absolute guarantee against external concurrent creators or billing outside
  the checked resource types. Limits availability is quota, not physical capacity
  or a price guarantee. Check your OCI billing console separately.

No real launch is needed to run the tests: `python -m unittest discover -s direct -p 'test_*.py'`.
