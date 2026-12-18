#!/usr/bin/env python3
"""Frankfurt Always Free A1 hunter. Default mode is read-only."""
import argparse
import fcntl
import hashlib
import json
import logging
import os
from pathlib import Path
import random
import re
import sys
import time
import urllib.parse
import urllib.request
import uuid

import oci

HOME = Path.home()
BASE = HOME / ".config/oracle-hunter"
STATE = HOME / ".local/state/oracle-hunter"
REGION = "eu-frankfurt-1"
SHAPE = "VM.Standard.A1.Flex"
CORES, RAM, DISK = 2, 12, 50
INTERVAL = 60
TOKEN_LIFETIME = 23 * 3600
LOG = logging.getLogger("oracle-hunter")


class Stop(Exception):
    pass


def write_state(path, data):
    # Persist before submitting a request; atomic rename + fsync for power loss.
    tmp = path.with_suffix(".tmp")
    with tmp.open("w") as stream:
        json.dump(data, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def notify(message):
    LOG.info("%s", message)
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat = os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat:
        return
    payload = {"chat_id": chat, "text": message}
    if os.environ.get("TELEGRAM_THREAD_ID"):
        payload["message_thread_id"] = os.environ["TELEGRAM_THREAD_ID"]
    try:
        with urllib.request.urlopen(
            "https://api.telegram.org/bot" + token + "/sendMessage",
            data=urllib.parse.urlencode(payload).encode(), timeout=10
        ) as response:
            if not json.load(response).get("ok"):
                LOG.warning("Telegram rejected notification.")
    except Exception:
        LOG.warning("Telegram delivery failed; see journal. No token logged.")


def all_rows(method, *args, **kwargs):
    return oci.pagination.list_call_get_all_results(method, *args, **kwargs).data


def active(resource):
    return resource.lifecycle_state != "TERMINATED"


def is_a1(vm):
    return vm.shape.startswith(("VM.Standard.A1", "BM.Standard.A1"))


class Hunter:
    def __init__(self, cfg, settings, key, state_path):
        self.root = cfg["tenancy"]
        self.settings = settings
        self.key = key
        self.path = state_path
        self.compute = oci.core.ComputeClient(cfg, timeout=(10, 30))
        self.identity = oci.identity.IdentityClient(cfg, timeout=(10, 30))
        self.network = oci.core.VirtualNetworkClient(cfg, timeout=(10, 30))
        self.storage = oci.core.BlockstorageClient(cfg, timeout=(10, 30))
        self.limits = oci.limits.LimitsClient(cfg, timeout=(10, 30))
        self.ads = []
        self.state = json.loads(self.path.read_text()) if self.path.exists() else {"next": 0}
        self.signature = hashlib.sha256(json.dumps(
            {"root": self.root, "user": cfg["user"], "region": cfg["region"],
             "settings": settings, "key": key,
             "shape": SHAPE, "cores": CORES, "ram": RAM, "disk": DISK},
            sort_keys=True).encode()).hexdigest()

    def save(self, **changes):
        self.state.update(changes)
        write_state(self.path, self.state)

    def done(self, message, instance_id):
        self.save(done=True, instance_id=instance_id, pending=None)
        notify(message)
        return None

    def preflight(self):
        subscriptions = self.identity.list_region_subscriptions(self.root).data
        if not any(r.is_home_region and r.region_name == REGION for r in subscriptions):
            raise Stop("Frankfurt is not the tenancy home region.")
        # AD names are tenancy-specific; do not assume prefix.
        self.ads = sorted(a.name for a in self.identity.list_availability_domains(self.root).data)
        if len(self.ads) != 3 or not all("EU-FRANKFURT-1-AD-" in a for a in self.ads):
            raise Stop("Expected three Frankfurt availability domains.")
        subnet = self.network.get_subnet(self.settings["subnet"]).data
        if subnet.lifecycle_state != "AVAILABLE" or subnet.prohibit_public_ip_on_vnic:
            raise Stop("Subnet is not available/public.")
        if subnet.availability_domain:
            raise Stop("Subnet is AD-specific; a regional public subnet is required.")
        image = self.compute.get_image(self.settings["image"]).data
        if (image.lifecycle_state != "AVAILABLE" or image.compartment_id is not None
                or not re.fullmatch(r"Canonical-Ubuntu-24\.04-aarch64-[0-9.]+-[0-9]+", image.display_name)):
            raise Stop("Expected an available Oracle platform Ubuntu 24.04 ARM image.")
        if not self.key.startswith(("ssh-rsa ", "ssh-ed25519 ", "ecdsa-sha2-")):
            raise Stop("No plain OpenSSH public key found.")

    def inventory(self):
        # ANY visible non-terminated A1 in this home region stops the hunt.
        compartments = [self.root] + [
            c.id for c in all_rows(self.identity.list_compartments, self.root,
                                  compartment_id_in_subtree=True, access_level="ANY")
            if c.lifecycle_state != "DELETED"
        ]
        existing = []
        other = []
        storage_gb = 0
        for compartment in compartments:
            for vm in all_rows(self.compute.list_instances, compartment):
                if active(vm):
                    if is_a1(vm):
                        existing.append(vm)
                    elif vm.shape != "VM.Standard.E2.1.Micro":
                        other.append(vm.shape)
            for volume in all_rows(self.storage.list_volumes, compartment_id=compartment):
                if active(volume):
                    storage_gb += int(volume.size_in_gbs)
            for ad in self.ads:
                for volume in all_rows(self.storage.list_boot_volumes,
                                       compartment_id=compartment, availability_domain=ad):
                    if active(volume):
                        storage_gb += int(volume.size_in_gbs)
        if existing:
            return existing, storage_gb
        if other:
            raise Stop("Other compute shapes detected; inspect free-tier usage manually.")
        if storage_gb + DISK > 200:
            raise Stop(f"Storage safety limit: {storage_gb} + {DISK} GB exceeds 200 GB.")
        return existing, storage_gb

    def quota(self, ad):
        # Limits service uses the compute service name, not the IAM quota family.
        values = []
        for name in ("standard-a1-core-count", "standard-a1-memory-count"):
            result = self.limits.get_resource_availability(
                "compute", name, self.root, availability_domain=ad
            ).data
            if result.available is None or result.used is None:
                raise Stop("Could not verify A1 resource quota.")
            values.append((result.available, result.used))
        return values

    def quotas(self):
        result = {ad: self.quota(ad) for ad in self.ads}
        # Count A1 usage across all ADs, including container instances if exposed by limits.
        if any(used > 0 for pairs in result.values() for _, used in pairs):
            raise Stop("A1 quota already in use; no new VM will be created.")
        return [ad for ad, pairs in result.items()
                if pairs[0][0] >= CORES and pairs[1][0] >= RAM]

    def details(self, ad):
        m = oci.core.models
        return m.LaunchInstanceDetails(
            availability_domain=ad, compartment_id=self.root, shape=SHAPE,
            display_name="arm-main",
            shape_config=m.LaunchInstanceShapeConfigDetails(ocpus=CORES, memory_in_gbs=RAM),
            create_vnic_details=m.CreateVnicDetails(subnet_id=self.settings["subnet"],
                                                   assign_public_ip=True),
            source_details=m.InstanceSourceViaImageDetails(image_id=self.settings["image"],
                                                           boot_volume_size_in_gbs=DISK,
                                                           boot_volume_vpus_per_gb=10),
            metadata={"ssh_authorized_keys": self.key},
            freeform_tags={"managed-by": "oracle-capacity-hunter"}
        )

    def step(self, check=False):
        if self.state.get("done"):
            LOG.info("Already completed. No more requests.")
            return None
        if self.state.get("halted") and not check:
            raise Stop("Persistent safety stop; inspect state and OCI before restarting.")
        existing, storage = self.inventory()
        if existing:
            vm = existing[0]
            message = f"A1 exists: {vm.display_name} ({vm.lifecycle_state}); no new instance."
            if check:
                LOG.info("%s", message)
                return None
            return self.done(message, vm.id)
        pending = self.state.get("pending")
        if pending and (pending["signature"] != self.signature
                        or time.time() - pending["created"] >= TOKEN_LIFETIME):
            raise Stop("Pending request changed or retry token approaching expiry; reconcile manually.")
        eligible = self.quotas()
        if not eligible:
            raise Stop("No AD has at least 2 OCPU and 12 GB of A1 quota.")
        if check:
            LOG.info("READ ONLY: storage %s + %s GB; eligible ADs: %s; no A1 detected.",
                     storage, DISK, ", ".join(eligible))
            return None
        if pending:
            ad = pending["ad"]
            if ad not in eligible:
                raise Stop("Pending request AD lost quota; reconcile manually.")
        else:
            start = self.state.get("next", 0) % len(self.ads)
            ad = next(self.ads[(start+i) % len(self.ads)] for i in range(len(self.ads))
                      if self.ads[(start+i) % len(self.ads)] in eligible)
            pending = {"ad": ad, "token": str(uuid.uuid4()), "created": time.time(),
                       "signature": self.signature}
            self.save(pending=pending)
        # Every submission is preceded by a durable cooldown and a durable request token.
        self.save(not_before=time.time() + INTERVAL)
        LOG.info("Trying %s (2 OCPU / 12 GB / 50 GB)", ad)
        try:
            result = self.compute.launch_instance(
                self.details(ad), opc_retry_token=pending["token"],
                retry_strategy=oci.retry.NoneRetryStrategy()
            ).data
        except oci.exceptions.ServiceError as exc:
            msg = str(exc.message).lower()
            if "out of host capacity" in msg:
                # Explicit capacity rejection: no successful launch to retry.
                self.save(pending=None, next=(self.ads.index(ad)+1) % len(self.ads),
                          backoff=0, not_before=time.time()+INTERVAL)
                LOG.info("Out of host capacity. Next AD in %ss.", INTERVAL)
                return INTERVAL
            if exc.status == 429 or exc.status in {500, 502, 503, 504}:
                return self.backoff(exc.status)
            raise Stop(f"OCI rejected launch: HTTP {exc.status}, {exc.code}. Pending retained.") from None
        except (oci.exceptions.RequestException, oci.exceptions.ConnectTimeout):
            return self.backoff("network")
        # Even PROVISIONING is a successful ACCEPTANCE. Do not retry or wait to launch again.
        return self.done(f"A1 launch accepted: {result.display_name} ({result.lifecycle_state}) "
                         f"in {ad}. OCI Console: Compute > Instances.", result.id)

    def backoff(self, reason):
        delay = min(900, max(120, self.state.get("backoff", 60)*2)) + random.randint(0, 15)
        self.save(backoff=delay, not_before=time.time()+delay)
        LOG.warning("Temporary OCI error %s; waiting %ss; same pending request retained.", reason, delay)
        return delay


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--run", action="store_true", help="Explicitly enable instance creation")
    args = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    os.umask(0o077)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (STATE/"lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            LOG.error("Another Hunter process holds the lock.")
            return 2
        hunter = None
        try:
            cfg = oci.config.from_file(str(HOME/".oci/config"), "DEFAULT")
            if cfg["region"] != REGION:
                raise Stop("OCI config must be eu-frankfurt-1.")
            settings = json.loads((BASE/"config.json").read_text())
            key = (BASE/"ssh.pub").read_text().strip()
            hunter = Hunter(cfg, settings, key, STATE/"state.json")
            if args.run and hunter.state.get("done"):
                LOG.info("Completed previously; nothing to do.")
                return 0
            if not args.run:
                hunter.preflight()
                hunter.step(check=True)
                return 0
            if hunter.state.get("halted"):
                LOG.error("Persistent safety stop; inspect state and OCI before restarting.")
                return 2
            # On reboot network may not be ready. Retry only transient preflight errors.
            while True:
                try:
                    hunter.preflight()
                    break
                except oci.exceptions.ServiceError as exc:
                    if exc.status not in {429, 500, 502, 503, 504}:
                        raise
                    time.sleep(hunter.backoff(exc.status))
                except (oci.exceptions.RequestException, oci.exceptions.ConnectTimeout):
                    time.sleep(hunter.backoff("network"))
            while True:
                delay = hunter.state.get("not_before", 0)-time.time()
                if delay > 0:
                    time.sleep(delay)
                try:
                    delay = hunter.step()
                    if delay is None:
                        return 0
                except oci.exceptions.ServiceError as exc:
                    if exc.status not in {429, 500, 502, 503, 504}:
                        raise Stop(f"OCI read failed: HTTP {exc.status}, {exc.code}. No launch.") from None
                    delay = hunter.backoff(exc.status)
                except (oci.exceptions.RequestException, oci.exceptions.ConnectTimeout):
                    delay = hunter.backoff("network")
                time.sleep(delay)
        except Exception as exc:
            if isinstance(exc, Stop):
                message = str(exc)
            elif isinstance(exc, oci.exceptions.ServiceError):
                message = f"OCI HTTP {exc.status}, {exc.code}"
            else:
                message = f"Unexpected {type(exc).__name__}; inspect configuration and journal."
            LOG.error("%s", message)
            if args.run and hunter and not hunter.state.get("done"):
                try:
                    hunter.save(halted=True)
                except Exception:
                    LOG.error("Could not persist halt; service will exit without automatic restart.")
                notify("Oracle Hunter STOPPED: " + message)
            return 2


if __name__ == "__main__":
    sys.exit(main())
