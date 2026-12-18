"""Offline tests; use a lightweight SDK stand-in when OCI SDK is unavailable."""
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace as N
from unittest import TestCase, main
from unittest.mock import Mock, patch
try:
    import oci
except ImportError:
    class ServiceError(Exception):
        def __init__(self, status, code, headers, message):
            self.status, self.code, self.message = status, code, message
    def model(**kwargs):
        return N(**kwargs)
    sys.modules["oci"] = N(exceptions=N(ServiceError=ServiceError, RequestException=type("RequestException",(Exception,),{}),
                                        ConnectTimeout=type("ConnectTimeout",(Exception,),{})),
                           core=N(models=N(LaunchInstanceDetails=model, LaunchInstanceShapeConfigDetails=model,
                                           CreateVnicDetails=model, InstanceSourceViaImageDetails=model)),
                           retry=N(NoneRetryStrategy=lambda: None))
import hunter

class Tests(TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.h = hunter.Hunter.__new__(hunter.Hunter)
        self.h.path = Path(self.temp.name)/"state.json"
        self.h.state = {"next": 0}
        self.h.root = "tenancy"
        self.h.key = "ssh-rsa example"
        self.h.settings = {"subnet": "subnet", "image": "image"}
        self.h.signature = "sig"
        self.h.ads = ["AD-1", "AD-2", "AD-3"]
        self.h.inventory = Mock(return_value=([], 47))
        self.h.quotas = Mock(return_value=self.h.ads)
        self.h.compute = Mock()
        self.h.compute.launch_instance.return_value = N(data=N(id="vm", display_name="arm-main", lifecycle_state="PROVISIONING"))
        self.notifier = patch.object(hunter, "notify")
        self.notifier.start()
        self.addCleanup(self.notifier.stop)

    def err(self, status, message):
        return hunter.oci.exceptions.ServiceError(status, "Error", {}, message)

    def test_read_only(self):
        self.assertIsNone(self.h.step(check=True))
        self.h.compute.launch_instance.assert_not_called()
        self.assertFalse(self.h.path.exists())

    def test_existing_stops(self):
        self.h.inventory.return_value = ([N(id="x", display_name="old", lifecycle_state="STOPPED")], 97)
        self.assertIsNone(self.h.step())
        self.assertTrue(self.h.state["done"])
        self.h.compute.launch_instance.assert_not_called()

    def test_success_even_provisioning(self):
        self.assertIsNone(self.h.step())
        self.assertTrue(self.h.state["done"])
        details = self.h.compute.launch_instance.call_args.args[0]
        self.assertEqual((details.shape_config.ocpus, details.shape_config.memory_in_gbs,
                          details.source_details.boot_volume_size_in_gbs), (2,12,50))
        self.assertIsNone(self.h.step())
        self.assertEqual(self.h.compute.launch_instance.call_count,1)

    def test_capacity_rotates(self):
        self.h.compute.launch_instance.side_effect = self.err(500, "Out of host capacity")
        self.h.step()
        token1 = self.h.compute.launch_instance.call_args.kwargs["opc_retry_token"]
        self.assertIsNone(self.h.state["pending"])
        self.h.step()
        self.assertEqual(self.h.compute.launch_instance.call_args.args[0].availability_domain, "AD-2")
        self.assertNotEqual(token1,self.h.compute.launch_instance.call_args.kwargs["opc_retry_token"])

    def test_retry_persisted(self):
        self.h.compute.launch_instance.side_effect = self.err(429,"Rate limit")
        self.assertGreaterEqual(self.h.step(),120)
        first = self.h.compute.launch_instance.call_args
        import json
        self.h.state = json.loads(self.h.path.read_text())
        self.h.step()
        second = self.h.compute.launch_instance.call_args
        self.assertEqual(first.kwargs["opc_retry_token"],second.kwargs["opc_retry_token"])
        self.assertEqual(first.args[0].availability_domain,second.args[0].availability_domain)

    def test_expired_stops(self):
        self.h.state["pending"] = dict(signature="sig", ad="AD-1", token="token",
                                       created=time.time()-hunter.TOKEN_LIFETIME-1)
        with self.assertRaises(hunter.Stop):
            self.h.step()
        self.h.compute.launch_instance.assert_not_called()

    def test_read_failure_no_create(self):
        self.h.inventory.side_effect = self.err(401,"Auth")
        with self.assertRaises(hunter.oci.exceptions.ServiceError):
            self.h.step()
        self.h.compute.launch_instance.assert_not_called()

    def test_no_quota_no_create(self):
        self.h.quotas.return_value=[]
        with self.assertRaises(hunter.Stop):
            self.h.step()
        self.h.compute.launch_instance.assert_not_called()

    def test_other_error_retains_token(self):
        self.h.compute.launch_instance.side_effect = self.err(400,"Unexpected")
        with self.assertRaises(hunter.Stop):
            self.h.step()
        self.assertIsNotNone(self.h.state["pending"])

if __name__=="__main__":
    main()
