"""Tests for cross-service exploit chain detection.

Chains are detected by rules rather than by the model so the flagship output
survives --scan-only, works offline, and returns the same answer twice.
"""

import unittest

from docksec import chains


def _stack(services):
    return {"services": services}


class TestExposedCredentialedDatastore(unittest.TestCase):
    """A datastore that is both reachable and has its password committed."""

    def test_public_port_plus_credential_is_critical(self):
        found = chains.detect(_stack({
            "db": {
                "image": "postgres:16",
                "ports": ["5432:5432"],
                "environment": {"POSTGRES_PASSWORD": "hunter2"},
            }
        }))
        self.assertTrue(found)
        self.assertEqual(found[0]["severity"], "CRITICAL")
        self.assertIn("PostgreSQL", found[0]["title"])

    def test_localhost_binding_is_not_a_chain(self):
        """Bound to 127.0.0.1 the datastore is not remotely reachable, so the
        credential alone is a finding rather than a path."""
        found = chains.detect(_stack({
            "db": {
                "image": "postgres:16",
                "ports": ["127.0.0.1:5432:5432"],
                "environment": {"POSTGRES_PASSWORD": "hunter2"},
            }
        }))
        self.assertEqual(found, [])

    def test_ipv6_loopback_binding_is_not_a_chain(self):
        """[::1] is the IPv6 form of 127.0.0.1, so it is not reachable either."""
        found = chains.detect(_stack({
            "db": {
                "image": "postgres:16",
                "ports": ["[::1]:5432:5432"],
                "environment": {"POSTGRES_PASSWORD": "hunter2"},
            }
        }))
        self.assertEqual(found, [])

    def test_any_loopback_address_is_not_a_chain(self):
        """All of 127.0.0.0/8 is loopback, and ::1 can be written out in full."""
        for port in (
            "127.0.0.2:5432:5432",
            "[0:0:0:0:0:0:0:1]:5432:5432",
            {"target": 5432, "published": 5432, "host_ip": "127.0.0.2"},
        ):
            with self.subTest(port=port):
                found = chains.detect(_stack({
                    "db": {
                        "image": "postgres:16",
                        "ports": [port],
                        "environment": {"POSTGRES_PASSWORD": "hunter2"},
                    }
                }))
                self.assertEqual(found, [])

    def test_non_loopback_address_is_a_chain(self):
        """An address that cannot be read as loopback counts as reachable."""
        for port in ("128.0.0.1:5432:5432", "999.999.999.999:5432:5432"):
            with self.subTest(port=port):
                found = chains.detect(_stack({
                    "db": {
                        "image": "postgres:16",
                        "ports": [port],
                        "environment": {"POSTGRES_PASSWORD": "hunter2"},
                    }
                }))
                self.assertTrue(found)

    def test_ipv6_all_interfaces_binding_is_a_chain(self):
        """[::] is the IPv6 form of 0.0.0.0, so the datastore is reachable."""
        found = chains.detect(_stack({
            "db": {
                "image": "postgres:16",
                "ports": ["[::]:5432:5432"],
                "environment": {"POSTGRES_PASSWORD": "hunter2"},
            }
        }))
        self.assertEqual(
            [c["chain_id"] for c in found],
            ["chain-exposed-credentialed-datastore"],
        )

    def test_no_credential_is_not_this_chain(self):
        found = chains.detect(_stack({
            "db": {"image": "postgres:16", "ports": ["5432:5432"]}
        }))
        chain_ids = [c["chain_id"] for c in found]
        self.assertNotIn("chain-exposed-credentialed-datastore", chain_ids)

    def test_secret_file_indirection_is_not_a_credential(self):
        """POSTGRES_PASSWORD_FILE points at a Docker secret - the recommended
        pattern - and must not be read as a committed password."""
        found = chains.detect(_stack({
            "db": {
                "image": "postgres:16",
                "ports": ["5432:5432"],
                "environment": {"POSTGRES_PASSWORD_FILE": "/run/secrets/db"},
            }
        }))
        self.assertEqual(found, [])

    def test_interpolated_value_is_not_a_committed_credential(self):
        found = chains.detect(_stack({
            "db": {
                "image": "postgres:16",
                "ports": ["5432:5432"],
                "environment": {"POSTGRES_PASSWORD": "${DB_PASSWORD}"},
            }
        }))
        self.assertEqual(found, [])

    def test_max_tokens_is_not_a_credential(self):
        """MAX_TOKENS contains TOKEN but is a model knob, not a secret (#427)."""
        found = chains.detect(_stack({
            "db": {
                "image": "postgres:16",
                "ports": ["5432:5432"],
                "environment": {
                    "MAX_TOKENS": "4096",
                    "TOKENIZERS_PARALLELISM": "false",
                    "POSTGRES_HOST_AUTH_METHOD": "scram-sha-256",
                    "TOKEN_TTL": "3600",
                    "ACCESS_TOKEN_EXPIRE_MINUTES": "30",
                    "AUTHOR": "docksec",
                    "TOKENIZER_CACHE": "/tmp/tok",
                },
            }
        }))
        chain_ids = [c["chain_id"] for c in found]
        self.assertNotIn("chain-exposed-credentialed-datastore", chain_ids)

    def test_concatenated_credential_name_is_a_credential(self):
        """GITHUBTOKEN / DBPASSWORD still count as committed credentials."""
        found = chains.detect(_stack({
            "db": {
                "image": "postgres:16",
                "ports": ["5432:5432"],
                "environment": {"DBPASSWORD": "hunter2"},
            }
        }))
        self.assertTrue(found)
        self.assertIn("chain-exposed-credentialed-datastore",
                      [c["chain_id"] for c in found])

    def test_plural_token_and_oauth_names_are_credentials(self):
        """SLACK_TOKENS / OAUTH_CLIENT still count as committed credentials."""
        for key in ("SLACK_TOKENS", "SOME_TOKENS", "GITHUB_TOKENS",
                    "API_TOKENS", "TOKENIZER_KEY", "OAUTH_CLIENT",
                    "BEARER_AUTH", "PROMPT_TOKENS", "FOO_TOKENS_PER_BAR"):
            with self.subTest(key=key):
                found = chains.detect(_stack({
                    "db": {
                        "image": "postgres:16",
                        "ports": ["5432:5432"],
                        "environment": {key: "abc"},
                    }
                }))
                self.assertIn(
                    "chain-exposed-credentialed-datastore",
                    [c["chain_id"] for c in found],
                    key,
                )

    def test_list_style_environment_is_handled(self):
        found = chains.detect(_stack({
            "db": {
                "image": "postgres:16",
                "ports": ["5432:5432"],
                "environment": ["POSTGRES_PASSWORD=hunter2"],
            }
        }))
        self.assertTrue(found)


class TestPublishedPortRanges(unittest.TestCase):
    """A sensitive port inside a published range is exposed too (#626)."""

    def _found(self, port):
        return chains.detect(_stack({
            "db": {
                "image": "postgres:16",
                "ports": [port],
                "environment": {"POSTGRES_PASSWORD": "hunter2"},
            }
        }))

    def _assert_postgres_exposed(self, port):
        found = self._found(port)
        self.assertEqual(
            [c["chain_id"] for c in found],
            ["chain-exposed-credentialed-datastore"],
        )
        self.assertIn("PostgreSQL", found[0]["title"])
        self.assertIn("Port 5432", found[0]["narrative"])

    def test_single_port_is_exposed(self):
        self._assert_postgres_exposed("5432:5432")

    def test_range_including_sensitive_port_is_exposed(self):
        self._assert_postgres_exposed("5432-5433:5432-5433")

    def test_long_syntax_range_including_sensitive_port_is_exposed(self):
        self._assert_postgres_exposed({"target": 80, "published": "5432-5433"})

    def test_range_without_sensitive_port_is_not_a_chain(self):
        self.assertEqual(self._found("8000-8010:8000-8010"), [])

    def test_loopback_range_is_not_a_chain(self):
        self.assertEqual(self._found("127.0.0.1:5432-5433:5432-5433"), [])


class TestUnauthenticatedAIServices(unittest.TestCase):
    """AI and notebook services have no login to steal.

    A credential-named environment variable next to them is usually a
    third-party API key (OPENAI_API_KEY, HF_TOKEN), not a credential for the
    service, so an exposed AI service must not become
    chain-exposed-credentialed-datastore.
    """

    AI_PORTS = {
        6006: "TensorBoard", 7860: "Gradio", 8265: "Ray dashboard",
        8888: "Jupyter", 11434: "Ollama API",
    }

    def test_exposed_ai_service_with_third_party_key_is_not_a_credentialed_datastore(self):
        for port, name in self.AI_PORTS.items():
            with self.subTest(service=name):
                found = chains.detect(_stack({
                    "ai": {
                        "image": "ai:1.0",
                        "ports": [f"{port}:{port}"],
                        "environment": {
                            "OPENAI_API_KEY": "sk-live-123",
                            "HF_TOKEN": "hf_123",
                        },
                    }
                }))
                self.assertEqual(
                    [c["chain_id"] for c in found], [],
                    msg=f"{name} ({port}) has no login for the key to authenticate to",
                )

    def test_credentialed_datastore_still_fires_chain_1(self):
        found = chains.detect(_stack({
            "db": {
                "image": "postgres:16",
                "ports": ["5432:5432"],
                "environment": {"POSTGRES_PASSWORD": "hunter2"},
            }
        }))
        self.assertEqual(
            [c["chain_id"] for c in found],
            ["chain-exposed-credentialed-datastore"],
        )

    def test_exposed_ai_service_is_still_a_lateral_target(self):
        """Listing the ports must not skip chain 3 for these services: an
        internet-facing service can still reach them on the shared network."""
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"]},
            "gradio": {
                "image": "gradio:1.0",
                "ports": ["7860:7860"],
                "environment": {"OPENAI_API_KEY": "sk-live-123"},
            },
        }))
        lateral = [c for c in found if c["chain_id"] == "chain-lateral-to-datastore"]
        self.assertEqual(len(lateral), 1)
        self.assertEqual(sorted(lateral[0]["services"]), ["gradio", "web"])

    def test_ai_ports_are_in_both_port_maps(self):
        self.assertLessEqual(set(self.AI_PORTS), set(chains.SENSITIVE_SERVICE_PORTS))
        self.assertEqual(set(self.AI_PORTS), chains.UNAUTHENTICATED_SERVICE_PORTS)


class TestExposedEscapePath(unittest.TestCase):
    """An exposed service that can already escape the container."""

    def test_socket_mount_plus_exposure_is_critical(self):
        found = chains.detect(_stack({
            "web": {
                "image": "nginx",
                "ports": ["80:80"],
                "volumes": ["/var/run/docker.sock:/var/run/docker.sock"],
            }
        }))
        self.assertTrue(any(c["chain_id"] == "chain-exposed-escape-path" for c in found))
        self.assertIn("Docker socket", found[0]["title"])

    def test_socket_destination_does_not_trigger_escape_chain(self):
        found = chains.detect(_stack({
            "web": {
                "image": "nginx",
                "ports": ["80:80"],
                "volumes": ["./fake.sock:/var/run/docker.sock"],
            }
        }))
        self.assertFalse(any(
            c["chain_id"] == "chain-exposed-escape-path" for c in found
        ))

    def test_socket_mount_is_found_in_every_spelling(self):
        for source in ("/var/run//docker.sock", "/var/run/./docker.sock"):
            for volume in (f"{source}:/s", {"type": "bind", "source": source, "target": "/s"}):
                with self.subTest(volume=volume):
                    found = chains.detect(_stack({
                        "web": {"image": "nginx", "ports": ["80:80"], "volumes": [volume]}
                    }))
                    self.assertEqual(
                        [c["chain_id"] for c in found], ["chain-exposed-escape-path"]
                    )

    def test_socket_mount_interpolation_and_windows_drive_parsing(self):
        self.assertEqual(
            chains._parse_volume("${DOCKER_SOCK:-/var/run/docker.sock}:/s"),
            ("${DOCKER_SOCK:-/var/run/docker.sock}", False),
        )
        self.assertEqual(
            chains._parse_volume(r"${DOCKER_SOCK:-C:\docker\docker.sock}:/s"),
            (r"${DOCKER_SOCK:-C:\docker\docker.sock}", False),
        )
        self.assertEqual(
            chains._parse_volume(r"C:\docker\docker.sock:/s:ro"),
            (r"C:\docker\docker.sock", True),
        )

    def test_privileged_plus_exposure_is_critical(self):
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"], "privileged": True}
        }))
        self.assertTrue(any(c["chain_id"] == "chain-exposed-escape-path" for c in found))

    def test_privileged_is_read_in_every_spelling(self):
        for value, found in (("true", 1), ("yes", 1), ("false", 0), ("no", 0)):
            with self.subTest(privileged=value):
                self.assertEqual(len(chains.detect(_stack({
                    "web": {"image": "nginx", "ports": ["80:80"], "privileged": value}
                }))), found)

    def test_quoted_read_only_mount_is_read_as_a_boolean(self):
        for value, read_only in (("true", True), ("yes", True), ("false", False), ("no", False)):
            with self.subTest(read_only=value):
                volume = {"type": "bind", "source": "/etc", "target": "/e", "read_only": value}
                self.assertEqual(chains._parse_volume(volume), ("/etc", read_only))

    def test_escape_path_without_exposure_is_not_a_chain(self):
        """Still a serious finding, but not a remotely reachable path - the
        compose rules report it on its own."""
        found = chains.detect(_stack({
            "worker": {"image": "busybox", "privileged": True}
        }))
        self.assertEqual(found, [])

    def test_host_network_counts_as_exposure(self):
        found = chains.detect(_stack({
            "web": {"image": "nginx", "network_mode": "host", "privileged": True}
        }))
        self.assertTrue(found)

    def test_escape_capability_is_read_in_every_spelling(self):
        for cap, name in (
            ("SYS_ADMIN", "SYS_ADMIN"), ("CAP_SYS_ADMIN", "SYS_ADMIN"),
            ("sys_admin", "SYS_ADMIN"), ("cap_sys_admin", "SYS_ADMIN"),
            ("ALL", "ALL"), ("all", "ALL"),
        ):
            with self.subTest(cap=cap):
                found = chains.detect(_stack({
                    "web": {"image": "nginx", "ports": ["80:80"], "cap_add": [cap]}
                }))
                self.assertEqual([c["chain_id"] for c in found], ["chain-exposed-escape-path"])
                self.assertEqual(found[0]["severity"], "CRITICAL")
                self.assertIn("compose-dangerous-capabilities", found[0]["finding_ids"])
                self.assertTrue(found[0]["title"].endswith(f"cap_add {name}"))
                self.assertIn("can allow", found[0]["narrative"])
                self.assertIn("runs as root", found[0]["narrative"])

    def test_escape_capability_with_host_network(self):
        found = chains.detect(_stack({
            "web": {"image": "nginx", "network_mode": "host", "cap_add": ["SYS_ADMIN"]}
        }))
        self.assertEqual([c["chain_id"] for c in found], ["chain-exposed-escape-path"])

    def test_escape_capability_with_explicit_root_user(self):
        for user in ("root", 0, "0:0"):
            with self.subTest(user=user):
                found = chains.detect(_stack({
                    "web": {"image": "nginx", "ports": ["80:80"], "user": user,
                            "cap_add": ["SYS_ADMIN"]}
                }))
                self.assertEqual([c["chain_id"] for c in found], ["chain-exposed-escape-path"])

    def test_both_escape_capabilities_give_one_chain(self):
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"], "cap_add": ["SYS_ADMIN", "ALL"]}
        }))
        self.assertEqual([c["chain_id"] for c in found], ["chain-exposed-escape-path"])
        self.assertTrue(found[0]["title"].endswith("cap_add ALL"))

    def test_privileged_and_socket_come_before_a_capability(self):
        for setting in (
            {"privileged": True},
            {"volumes": ["/var/run/docker.sock:/var/run/docker.sock"]},
        ):
            with self.subTest(setting=setting):
                web = {"image": "nginx", "ports": ["80:80"], **setting}
                self.assertEqual(
                    chains.detect(_stack({"web": {**web, "cap_add": ["SYS_ADMIN"]}})),
                    chains.detect(_stack({"web": web})),
                )

    def test_escape_capability_without_a_path_is_not_a_chain(self):
        for config in (
            {"ports": ["80:80"], "user": "1000"},
            {"ports": ["80:80"], "user": "app"},
            {},
            {"ports": ["127.0.0.1:80:80"]},
        ):
            with self.subTest(config=config):
                self.assertEqual(chains.detect(_stack({
                    "web": {"image": "nginx", "cap_add": ["SYS_ADMIN"], **config}
                })), [])

    def test_other_capabilities_are_not_an_escape(self):
        for config in (
            {"cap_add": ["NET_ADMIN"]}, {"cap_add": ["SYS_PTRACE"]},
            {"cap_add": ["NET_BIND_SERVICE"]}, {"pid": "host"},
        ):
            with self.subTest(config=config):
                self.assertEqual(chains.detect(_stack({
                    "web": {"image": "nginx", "ports": ["80:80"], **config}
                })), [])

    def test_malformed_cap_add_is_ignored(self):
        for cap_add in (None, [], "SYS_ADMIN", {"SYS_ADMIN": 1}, [None, 1]):
            with self.subTest(cap_add=cap_add):
                self.assertEqual(chains.detect(_stack({
                    "web": {"image": "nginx", "ports": ["80:80"], "cap_add": cap_add}
                })), [])


class TestLateralMovement(unittest.TestCase):
    """The chain no per-service view can see: each service looks acceptable,
    the pair is a path."""

    def test_internet_facing_service_reaching_a_credentialed_datastore(self):
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"]},
            "db": {
                "image": "postgres:16",
                "environment": {"POSTGRES_PASSWORD": "hunter2"},
            },
        }))
        lateral = [c for c in found if c["chain_id"] == "chain-lateral-to-datastore"]
        self.assertEqual(len(lateral), 1)
        self.assertEqual(sorted(lateral[0]["services"]), ["db", "web"])

    def test_network_segmentation_breaks_the_chain(self):
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"], "networks": ["front"]},
            "db": {
                "image": "postgres:16", "networks": ["back"],
                "environment": {"POSTGRES_PASSWORD": "hunter2"},
            },
        }))
        self.assertEqual(
            [c for c in found if c["chain_id"] == "chain-lateral-to-datastore"], []
        )

    def test_default_network_is_shared_implicitly(self):
        """Services with no networks key all join the default network - the
        reason this chain is so common."""
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"]},
            "db": {"image": "postgres", "environment": {"POSTGRES_PASSWORD": "x"}},
        }))
        lateral = [c for c in found if c["chain_id"] == "chain-lateral-to-datastore"]
        self.assertTrue(lateral)
        self.assertIn("default network", lateral[0]["narrative"])

    def test_publicly_exposed_datastore_is_not_double_reported(self):
        """That case is the stronger chain-1; reporting both would be noise."""
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"]},
            "db": {
                "image": "postgres", "ports": ["5432:5432"],
                "environment": {"POSTGRES_PASSWORD": "x"},
            },
        }))
        self.assertEqual(
            [c for c in found if c["chain_id"] == "chain-lateral-to-datastore"], []
        )

    def test_host_network_mode_does_not_join_default_network(self):
        found = chains.detect(_stack({
            "web": {"image": "nginx", "network_mode": "host"},
            "db": {"image": "postgres:16", "environment": {"POSTGRES_PASSWORD": "x"}},
        }))
        self.assertEqual(
            [c for c in found if c["chain_id"] == "chain-lateral-to-datastore"], []
        )

    def test_none_network_mode_does_not_join_default_network(self):
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"]},
            "db": {
                "image": "postgres:16",
                "network_mode": "none",
                "environment": {"POSTGRES_PASSWORD": "x"},
            },
        }))
        self.assertEqual(
            [c for c in found if c["chain_id"] == "chain-lateral-to-datastore"], []
        )

    def test_two_none_network_mode_services_do_not_share_a_network(self):
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"], "network_mode": "none"},
            "db": {
                "image": "postgres:16",
                "network_mode": "none",
                "environment": {"POSTGRES_PASSWORD": "x"},
            },
        }))
        self.assertEqual(
            [c for c in found if c["chain_id"] == "chain-lateral-to-datastore"], []
        )

    def test_segmentation_finding_only_when_no_service_sets_networks(self):
        rule = "compose-no-network-segmentation"
        web = {"image": "nginx", "ports": ["80:80"]}
        db = {"image": "postgres:16", "environment": {"POSTGRES_PASSWORD": "x"}}
        found = chains.detect(_stack({"web": web, "db": db}))
        lateral = [c for c in found if c["chain_id"] == "chain-lateral-to-datastore"]
        self.assertEqual(len(lateral), 1)
        self.assertIn(rule, lateral[0]["finding_ids"])
        for network in ("app", "default"):
            found = chains.detect(_stack({
                "web": {**web, "networks": [network]},
                "db": {**db, "networks": [network]},
            }))
            lateral = [c for c in found if c["chain_id"] == "chain-lateral-to-datastore"]
            self.assertEqual(len(lateral), 1)
            self.assertNotIn(rule, lateral[0]["finding_ids"])
        found = chains.detect(_stack({
            "web": web,
            "db": db,
            "other": {"image": "busybox", "networks": ["isolated"]},
        }))
        lateral = [c for c in found if c["chain_id"] == "chain-lateral-to-datastore"]
        self.assertEqual(len(lateral), 1)
        self.assertNotIn(rule, lateral[0]["finding_ids"])


class TestLateralEscape(unittest.TestCase):
    """An internet-facing service that can reach one able to control the host."""

    WEB = {"image": "nginx", "ports": ["80:80"]}
    WORKER = {"image": "worker", "privileged": True}

    def _found(self, web, worker):
        return [
            c for c in chains.detect(_stack({"web": web, "worker": worker}))
            if c["chain_id"] == "chain-lateral-to-escape"
        ]

    def test_privileged_service_is_critical(self):
        found = self._found(self.WEB, self.WORKER)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "CRITICAL")
        self.assertEqual(found[0]["services"], ["web", "worker"])
        self.assertIn("compose-privileged", found[0]["finding_ids"])

    def test_socket_mounting_service_is_critical(self):
        found = self._found(self.WEB, {
            "image": "worker",
            "volumes": ["/var/run/docker.sock:/var/run/docker.sock"],
        })
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "CRITICAL")
        self.assertIn("compose-docker-socket-mount", found[0]["finding_ids"])

    def test_escape_capability_is_critical(self):
        for cap in ("SYS_ADMIN", "ALL"):
            with self.subTest(cap=cap):
                found = self._found(self.WEB, {"image": "worker", "cap_add": [cap]})
                self.assertEqual(len(found), 1)
                self.assertEqual(found[0]["severity"], "CRITICAL")
                self.assertEqual(found[0]["services"], ["web", "worker"])
                self.assertEqual(
                    found[0]["finding_ids"],
                    ["compose-dangerous-capabilities", "compose-no-network-segmentation"],
                )
                self.assertIn("can allow", found[0]["narrative"])
                self.assertIn("runs as root", found[0]["narrative"])

    def test_escape_capability_follows_network_mode(self):
        for mode, count in (("service:web", 1), ("none", 0)):
            with self.subTest(network_mode=mode):
                self.assertEqual(len(self._found(self.WEB, {
                    "image": "worker", "cap_add": ["SYS_ADMIN"], "network_mode": mode,
                })), count)

    def test_escape_capability_with_non_root_user_is_not_a_chain(self):
        self.assertEqual(self._found(self.WEB, {
            "image": "worker", "cap_add": ["SYS_ADMIN"], "user": "1000",
        }), [])

    def test_other_capability_is_not_a_chain(self):
        self.assertEqual(self._found(self.WEB, {
            "image": "worker", "cap_add": ["NET_ADMIN"],
        }), [])

    def test_ordinary_service_is_not_a_chain(self):
        self.assertEqual(self._found(self.WEB, {"image": "worker"}), [])

    def test_separate_networks_are_not_a_chain(self):
        self.assertEqual(self._found(
            {**self.WEB, "networks": ["front"]},
            {**self.WORKER, "networks": ["back"]},
        ), [])

    def test_localhost_only_entry_is_not_a_chain(self):
        self.assertEqual(self._found(
            {"image": "nginx", "ports": ["127.0.0.1:80:80"]}, self.WORKER,
        ), [])

    def test_localhost_only_target_is_not_a_chain(self):
        self.assertEqual(self._found(
            self.WEB, {**self.WORKER, "ports": ["127.0.0.1:9000:9000"]},
        ), [])

    def test_exposed_target_is_left_to_the_escape_path_chain(self):
        self.assertEqual(self._found(
            self.WEB, {**self.WORKER, "ports": ["9000:9000"]},
        ), [])

    def test_entry_that_can_already_escape_is_not_double_reported(self):
        self.assertEqual(self._found(
            {**self.WEB, "privileged": True}, self.WORKER,
        ), [])

    def test_escape_capability_does_not_hide_a_reachable_escape(self):
        found = chains.detect(_stack({
            "web": {**self.WEB, "cap_add": ["SYS_ADMIN"]}, "worker": self.WORKER,
        }))
        self.assertEqual([(c["chain_id"], c["severity"]) for c in found], [
            ("chain-exposed-escape-path", "CRITICAL"),
            ("chain-lateral-to-escape", "CRITICAL"),
        ])

    def test_segmentation_finding_only_when_no_service_sets_networks(self):
        rule = "compose-no-network-segmentation"
        self.assertIn(rule, self._found(self.WEB, self.WORKER)[0]["finding_ids"])
        for network in ("app", "default"):
            found = self._found(
                {**self.WEB, "networks": [network]},
                {**self.WORKER, "networks": [network]},
            )
            self.assertEqual(len(found), 1)
            self.assertNotIn(rule, found[0]["finding_ids"])


class TestExposedHostMount(unittest.TestCase):
    """An internet-facing service that bind-mounts a sensitive host path."""

    def test_writable_mount_as_root_is_critical(self):
        found = chains.detect(_stack({
            "web": {
                "image": "nginx",
                "ports": ["80:80"],
                "volumes": ["/etc:/host_etc"],
            }
        }))
        host_mounts = [c for c in found if c["chain_id"] == "chain-exposed-host-mount"]
        self.assertEqual(len(host_mounts), 1)
        self.assertEqual(host_mounts[0]["severity"], "CRITICAL")
        self.assertEqual(host_mounts[0]["services"], ["web"])
        self.assertIn("compose-sensitive-host-mount", host_mounts[0]["finding_ids"])
        self.assertIn("/etc", host_mounts[0]["title"])

    def test_readonly_mount_as_root_is_high(self):
        found = chains.detect(_stack({
            "web": {
                "image": "nginx",
                "ports": ["80:80"],
                "volumes": ["/etc:/host_etc:ro"],
            }
        }))
        host_mounts = [c for c in found if c["chain_id"] == "chain-exposed-host-mount"]
        self.assertEqual(len(host_mounts), 1)
        self.assertEqual(host_mounts[0]["severity"], "HIGH")

    def test_only_the_user_part_decides_whether_a_service_is_root(self):
        """In "user:group", the group does not change who the process runs as."""
        for user, severity in (
            ("0:1000", "CRITICAL"),
            ("root:staff", "CRITICAL"),
            ("1000:0", "HIGH"),
        ):
            with self.subTest(user=user):
                found = chains.detect(_stack({
                    "web": {
                        "image": "nginx",
                        "user": user,
                        "ports": ["80:80"],
                        "volumes": ["/etc:/host_etc"],
                    }
                }))
                host_mounts = [c for c in found if c["chain_id"] == "chain-exposed-host-mount"]
                self.assertEqual(len(host_mounts), 1)
                self.assertEqual(host_mounts[0]["severity"], severity)

    def test_writable_mount_with_non_root_user_is_high(self):
        found = chains.detect(_stack({
            "web": {
                "image": "nginx",
                "user": "1000:1000",
                "ports": ["80:80"],
                "volumes": ["/root/.ssh:/keys"],
            }
        }))
        host_mounts = [c for c in found if c["chain_id"] == "chain-exposed-host-mount"]
        self.assertEqual(len(host_mounts), 1)
        self.assertEqual(host_mounts[0]["severity"], "HIGH")

    def test_long_syntax_bind_mount_is_detected(self):
        found = chains.detect(_stack({
            "web": {
                "image": "nginx",
                "ports": ["80:80"],
                "volumes": [
                    {"type": "bind", "source": "/proc", "target": "/host_proc", "read_only": True}
                ],
            }
        }))
        host_mounts = [c for c in found if c["chain_id"] == "chain-exposed-host-mount"]
        self.assertEqual(len(host_mounts), 1)
        self.assertEqual(host_mounts[0]["severity"], "HIGH")

    def test_root_filesystem_mount_is_critical(self):
        found = chains.detect(_stack({
            "web": {
                "image": "nginx",
                "ports": ["80:80"],
                "volumes": ["/:/host"],
            }
        }))
        host_mounts = [c for c in found if c["chain_id"] == "chain-exposed-host-mount"]
        self.assertEqual(len(host_mounts), 1)
        self.assertEqual(host_mounts[0]["severity"], "CRITICAL")

    def test_not_internet_facing_is_not_a_chain(self):
        found = chains.detect(_stack({
            "worker": {
                "image": "alpine",
                "volumes": ["/etc:/host_etc"],
            }
        }))
        self.assertEqual(found, [])

    def test_localhost_only_port_is_not_a_chain(self):
        found = chains.detect(_stack({
            "web": {
                "image": "nginx",
                "ports": ["127.0.0.1:8080:80"],
                "volumes": ["/etc:/host_etc"],
            }
        }))
        self.assertEqual(found, [])

    def test_named_volume_and_non_sensitive_paths_do_not_fire(self):
        found = chains.detect(_stack({
            "web": {
                "image": "nginx",
                "ports": ["80:80"],
                "volumes": [
                    "appdata:/var/lib/app",
                    "./data:/app/data",
                    "/srv/appdata:/data:ro",
                    "/etcetera:/app",
                    {"type": "volume", "source": "mydata", "target": "/etc"},
                ],
            }
        }))
        self.assertEqual(
            [c for c in found if c["chain_id"] == "chain-exposed-host-mount"], []
        )

    def test_does_not_duplicate_exposed_escape_path(self):
        """Docker socket and privileged services are already covered by
        chain-exposed-escape-path on the same service."""
        found = chains.detect(_stack({
            "sock_web": {
                "image": "nginx",
                "ports": ["80:80"],
                "volumes": ["/var/run/docker.sock:/var/run/docker.sock"],
            },
            "run_sock_web": {
                "image": "nginx",
                "ports": ["82:80"],
                "volumes": ["/run/docker.sock:/var/run/docker.sock"],
            },
            "priv_web": {
                "image": "nginx",
                "ports": ["81:80"],
                "privileged": True,
                "volumes": ["/etc:/host_etc"],
            },
        }))
        self.assertEqual(
            [c for c in found if c["chain_id"] == "chain-exposed-host-mount"], []
        )
        escape = [c for c in found if c["chain_id"] == "chain-exposed-escape-path"]
        self.assertEqual(len(escape), 3)

    def test_escape_capability_does_not_hide_the_host_mount(self):
        for cap in ("SYS_ADMIN", "ALL"):
            with self.subTest(cap=cap):
                found = chains.detect(_stack({
                    "web": {"image": "nginx", "ports": ["80:80"], "cap_add": [cap],
                            "volumes": ["/etc:/host_etc"]},
                }))
                self.assertEqual([(c["chain_id"], c["severity"]) for c in found], [
                    ("chain-exposed-escape-path", "CRITICAL"),
                    ("chain-exposed-host-mount", "CRITICAL"),
                ])

    def test_run_is_treated_like_var_run(self):
        """/var/run links to /run, but only /var/run was listed (#423)."""
        for path in ("/run", "/var/run", "/run/containerd", "/var/run/containerd"):
            with self.subTest(path=path):
                found = chains.detect(_stack({
                    "web": {
                        "image": "nginx",
                        "ports": ["80:80"],
                        "volumes": [f"{path}:/host"],
                    }
                }))
                self.assertEqual(
                    [c["chain_id"] for c in found], ["chain-exposed-host-mount"]
                )
                self.assertIn(path, found[0]["title"])

    def test_multiple_sensitive_mounts_emit_single_chain_for_service(self):
        found = chains.detect(_stack({
            "web": {
                "image": "nginx",
                "ports": ["80:80"],
                "volumes": ["/etc:/host_etc:ro", "/sys:/host_sys"],
            }
        }))
        host_mounts = [c for c in found if c["chain_id"] == "chain-exposed-host-mount"]
        self.assertEqual(len(host_mounts), 1)
        self.assertEqual(host_mounts[0]["severity"], "CRITICAL")
        self.assertIn("/etc", host_mounts[0]["title"])
        self.assertIn("/sys", host_mounts[0]["title"])


class TestSharedVolumeEscalation(unittest.TestCase):
    """An exposed service writes into a volume a more privileged one mounts."""

    def _found(self, services):
        return [
            c for c in chains.detect(_stack(services))
            if c["chain_id"] == "chain-shared-volume-escalation"
        ]

    def test_root_service_sharing_a_named_volume_is_high(self):
        found = self._found({
            "web": {"image": "nginx", "ports": ["80:80"],
                    "volumes": ["uploads:/var/www/uploads"]},
            "worker": {"image": "worker", "volumes": ["uploads:/data"]},
        })
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "HIGH")
        self.assertEqual(found[0]["services"], ["web", "worker"])
        self.assertIn("compose-no-non-root-user", found[0]["finding_ids"])
        self.assertIn("read-only", found[0]["fix"])

    def test_explicit_root_user_is_high(self):
        for user in ("root", "0", "0:0", 0, "0:1000", "root:staff", "0:root"):
            with self.subTest(user=user):
                found = self._found({
                    "web": {"image": "nginx", "ports": ["80:80"],
                            "volumes": ["uploads:/var/www/uploads"]},
                    "worker": {"image": "worker", "user": user,
                               "volumes": ["uploads:/data"]},
                })
                self.assertEqual(len(found), 1)
                self.assertEqual(found[0]["severity"], "HIGH")

    def test_long_syntax_is_parsed(self):
        found = self._found({
            "web": {"image": "nginx", "ports": ["80:80"], "volumes": [
                {"type": "volume", "source": "uploads", "target": "/uploads"},
            ]},
            "worker": {"image": "worker", "volumes": [
                {"type": "volume", "source": "uploads", "target": "/data",
                 "read_only": False},
            ]},
        })
        self.assertEqual(len(found), 1)

    def test_same_host_path_is_shared(self):
        """A trailing slash, or one side in long syntax, is still the same path."""
        found = self._found({
            "web": {"image": "nginx", "ports": ["80:80"],
                    "volumes": ["./scripts/:/srv/scripts:rw"]},
            "runner": {"image": "runner", "volumes": [
                {"type": "bind", "source": "./scripts", "target": "/scripts"},
            ]},
        })
        self.assertEqual(len(found), 1)
        self.assertIn("'./scripts'", found[0]["title"])

    def test_privileged_reader_is_critical_even_read_only(self):
        found = self._found({
            "web": {"image": "nginx", "ports": ["80:80"],
                    "volumes": ["workspace:/workspace"]},
            "runner": {"image": "runner", "user": "1000", "privileged": True,
                       "volumes": ["workspace:/workspace:ro"]},
        })
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "CRITICAL")
        self.assertIn("compose-privileged", found[0]["finding_ids"])
        self.assertIn("Stop sharing", found[0]["fix"])

    def test_socket_mounting_reader_is_critical(self):
        found = self._found({
            "web": {"image": "nginx", "ports": ["80:80"],
                    "volumes": ["workspace:/workspace"]},
            "runner": {"image": "runner", "volumes": [
                "/var/run/docker.sock:/var/run/docker.sock",
                {"type": "volume", "source": "workspace", "target": "/w",
                 "read_only": True},
            ]},
        })
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "CRITICAL")
        self.assertIn("compose-docker-socket-mount", found[0]["finding_ids"])

    def test_escape_capability_reader_is_critical_even_read_only(self):
        for cap in ("SYS_ADMIN", "ALL"):
            for volume in ("uploads:/data", "uploads:/data:ro"):
                with self.subTest(cap=cap, volume=volume):
                    found = self._found({
                        "web": {"image": "nginx", "ports": ["80:80"],
                                "volumes": ["uploads:/uploads"]},
                        "worker": {"image": "worker", "cap_add": [cap],
                                   "volumes": [volume]},
                    })
                    self.assertEqual(len(found), 1)
                    self.assertEqual(found[0]["severity"], "CRITICAL")
                    self.assertIn("compose-dangerous-capabilities", found[0]["finding_ids"])
                    self.assertIn("Stop sharing", found[0]["fix"])
                    self.assertIn("can allow", found[0]["narrative"])
                    self.assertIn("runs as root", found[0]["narrative"])

    def test_escape_capability_with_non_root_user_is_not_a_chain(self):
        self.assertEqual(self._found({
            "web": {"image": "nginx", "ports": ["80:80"],
                    "volumes": ["uploads:/uploads"]},
            "worker": {"image": "worker", "user": "1000", "cap_add": ["SYS_ADMIN"],
                       "volumes": ["uploads:/data"]},
        }), [])

    def test_other_capability_stays_high(self):
        found = self._found({
            "web": {"image": "nginx", "ports": ["80:80"],
                    "volumes": ["uploads:/uploads"]},
            "worker": {"image": "worker", "cap_add": ["NET_ADMIN"],
                       "volumes": ["uploads:/data"]},
        })
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "HIGH")
        self.assertIn("compose-no-non-root-user", found[0]["finding_ids"])

    def test_exposed_service_mounting_read_only_is_not_a_chain(self):
        for volume in ("uploads:/uploads:ro", {
            "type": "volume", "source": "uploads", "target": "/uploads",
            "read_only": True,
        }):
            with self.subTest(volume=volume):
                self.assertEqual(self._found({
                    "web": {"image": "nginx", "ports": ["80:80"],
                            "volumes": [volume]},
                    "worker": {"image": "worker", "privileged": True,
                               "volumes": ["uploads:/data"]},
                }), [])

    def test_read_only_unprivileged_reader_is_not_a_chain(self):
        for volume in ("uploads:/data:ro", {
            "type": "volume", "source": "uploads", "target": "/data",
            "read_only": True,
        }):
            with self.subTest(volume=volume):
                self.assertEqual(self._found({
                    "web": {"image": "nginx", "ports": ["80:80"],
                            "volumes": ["uploads:/uploads"]},
                    "worker": {"image": "worker", "volumes": [volume]},
                }), [])

    def test_different_volumes_are_not_a_chain(self):
        self.assertEqual(self._found({
            "web": {"image": "nginx", "ports": ["80:80"],
                    "volumes": ["uploads:/data", "/data"]},
            "worker": {"image": "worker", "privileged": True,
                       "volumes": ["scripts:/data", "/data"]},
        }), [])

    def test_non_root_writer_is_not_a_chain(self):
        self.assertEqual(self._found({
            "web": {"image": "nginx", "ports": ["80:80"],
                    "volumes": ["uploads:/uploads"]},
            "worker": {"image": "worker", "user": "1000",
                       "volumes": ["uploads:/data"]},
        }), [])

    def test_two_exposed_services_are_not_a_chain(self):
        self.assertEqual(self._found({
            "web": {"image": "nginx", "ports": ["80:80"],
                    "volumes": ["uploads:/uploads"]},
            "api": {"image": "api", "ports": ["8080:8080"],
                    "volumes": ["uploads:/data"]},
        }), [])

    def test_exposed_escape_path_takes_precedence(self):
        """An exposed service that can escape by itself is the stronger
        chain-2; reporting the volume path as well would be noise."""
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"], "privileged": True,
                    "volumes": ["uploads:/uploads"]},
            "worker": {"image": "worker", "volumes": ["uploads:/data"]},
        }))
        self.assertEqual(
            [c["chain_id"] for c in found], ["chain-exposed-escape-path"]
        )

    def test_escape_capability_does_not_hide_the_shared_volume(self):
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"], "cap_add": ["SYS_ADMIN"],
                    "volumes": ["uploads:/uploads"]},
            "worker": {"image": "worker", "volumes": ["uploads:/data"]},
        }))
        self.assertEqual([(c["chain_id"], c["severity"]) for c in found], [
            ("chain-exposed-escape-path", "CRITICAL"),
            ("chain-shared-volume-escalation", "HIGH"),
        ])

    def test_exposed_host_mount_takes_precedence_for_that_path(self):
        """A sensitive host path the exposed service mounts is already
        chain-exposed-host-mount; other shared volumes are still reported."""
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"],
                    "volumes": ["/etc/:/host_etc", "uploads:/uploads"]},
            "worker": {"image": "worker",
                       "volumes": ["/etc:/host_etc", "uploads:/data"]},
        }))
        self.assertEqual(
            sorted(c["chain_id"] for c in found),
            ["chain-exposed-host-mount", "chain-shared-volume-escalation"],
        )
        shared = [c for c in found if c["chain_id"] == "chain-shared-volume-escalation"]
        self.assertIn("'uploads'", shared[0]["title"])
        self.assertNotIn("/etc", shared[0]["title"])


class TestChainQuality(unittest.TestCase):
    def test_chains_are_ordered_most_severe_first(self):
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"]},
            "db": {
                "image": "postgres", "ports": ["5432:5432"],
                "environment": {"POSTGRES_PASSWORD": "x"},
            },
            "cache": {"image": "redis", "environment": {"REDIS_PASSWORD": "y"}},
        }))
        severities = [c["severity"] for c in found]
        ranked = sorted(severities, key=lambda s: {"CRITICAL": 0, "HIGH": 1}.get(s, 2))
        self.assertEqual(severities, ranked)

    def test_every_chain_names_a_concrete_fix(self):
        found = chains.detect(_stack({
            "web": {"image": "nginx", "ports": ["80:80"], "privileged": True},
            "db": {"image": "postgres", "environment": {"POSTGRES_PASSWORD": "x"}},
        }))
        self.assertTrue(found)
        for chain in found:
            self.assertTrue(chain["fix"], f"{chain['chain_id']} has no fix")
            self.assertTrue(chain["narrative"])
            self.assertTrue(chain["finding_ids"])

    def test_detection_is_deterministic(self):
        stack = _stack({
            "web": {"image": "nginx", "ports": ["80:80"]},
            "db": {"image": "postgres", "environment": {"POSTGRES_PASSWORD": "x"}},
        })
        first = chains.detect(stack)
        for _ in range(4):
            self.assertEqual(chains.detect(stack), first)


class TestEdgeCases(unittest.TestCase):
    def test_empty_and_malformed_input(self):
        for data in (None, {}, {"services": {}}, {"services": "not a dict"}):
            with self.subTest(data=data):
                self.assertEqual(chains.detect(data), [])

    def test_malformed_service_names_do_not_crash(self):
        chains.detect(_stack({
            "a": {"image": "x", "container_name": ["db"]},
            "b": {"image": "x", "networks": {"n": {"aliases": 5}, "m": None}},
            "c": {"image": "x", "environment": {"DATABASE_URL": "postgres://u:p@db/x"}},
        }))

    def test_non_dict_service_config_is_skipped(self):
        self.assertEqual(chains.detect(_stack({"web": "nope"})), [])

    def test_long_syntax_ports_are_parsed(self):
        found = chains.detect(_stack({
            "db": {
                "image": "postgres",
                "ports": [{"target": 5432, "published": 5432, "protocol": "tcp"}],
                "environment": {"POSTGRES_PASSWORD": "x"},
            }
        }))
        self.assertTrue(found)


class TestBundledExamples(unittest.TestCase):
    """End-to-end on the examples an evaluator runs first."""

    def _load(self, name):
        from ruamel.yaml import YAML
        with open(f"examples/compose/{name}") as handle:
            return YAML(typ="safe").load(handle)

    def test_insecure_example_has_chains(self):
        found = chains.detect(self._load("docker-compose-insecure.yml"))
        self.assertGreaterEqual(len(found), 2)
        self.assertTrue(any(c["severity"] == "CRITICAL" for c in found))

    def test_secure_example_has_none(self):
        """A hardened stack must produce no chains, or the signal is noise."""
        self.assertEqual(chains.detect(self._load("docker-compose-secure.yml")), [])


if __name__ == "__main__":
    unittest.main()


class TestRuleDocumentation(unittest.TestCase):
    """Every compose rule must have a documentation page.

    A rule that exists only as a string in a Python file gives a reviewer no way
    to judge whether a finding is real, and nothing for a search engine to find.
    """

    def _rule_ids(self):
        import re
        from pathlib import Path

        source = Path("docksec/compose_scanner.py").read_text()
        return set(re.findall(r'"(compose-[a-z-]+)"', source))

    def _tracked_pages(self):
        """Rule pages as git sees them, not as the working tree does.

        Checking the filesystem alone passed locally while CI failed: the page
        for compose-latest-or-untagged-image existed on disk but was matched by
        an unanchored `*TEST*.md` ignore rule ("latest" contains "test"), so it
        was never committed. A doc-coverage guard that cannot see that is not
        guarding much.
        """
        import subprocess

        result = subprocess.run(
            ["git", "ls-files", "docs/rules/compose-*.md"],
            capture_output=True, text=True, check=False,
        )
        if result.returncode != 0:
            self.skipTest("not a git checkout")
        return {
            line.rsplit("/", 1)[-1].removesuffix(".md")
            for line in result.stdout.splitlines() if line.strip()
        }

    def test_every_rule_has_a_page(self):
        from pathlib import Path

        documented = {p.stem for p in Path("docs/rules").glob("compose-*.md")}
        missing = self._rule_ids() - documented
        self.assertFalse(missing, f"rules with no documentation page: {sorted(missing)}")

    def test_every_rule_page_is_committed(self):
        """A page that exists only in the working tree ships to nobody."""
        missing = self._rule_ids() - self._tracked_pages()
        self.assertFalse(
            missing,
            f"rule pages exist on disk but are not tracked by git (check "
            f".gitignore): {sorted(missing)}",
        )

    def test_no_orphan_pages(self):
        """A page for a rule that no longer exists is worse than none: it
        documents behaviour the tool does not have."""
        from pathlib import Path

        documented = {p.stem for p in Path("docs/rules").glob("compose-*.md")}
        orphans = documented - self._rule_ids()
        self.assertFalse(orphans, f"pages for rules that no longer exist: {sorted(orphans)}")

    def test_pages_carry_the_required_sections(self):
        from pathlib import Path

        required = [
            "## What it catches",
            "## Why it matters",
            "## How to fix it",
            "## When you might keep it",
        ]
        for page in Path("docs/rules").glob("compose-*.md"):
            text = page.read_text()
            for section in required:
                with self.subTest(page=page.name, section=section):
                    self.assertIn(section, text)

    def test_index_lists_every_rule(self):
        from pathlib import Path

        index = Path("docs/rules/README.md").read_text()
        for rule_id in self._rule_ids():
            with self.subTest(rule=rule_id):
                self.assertIn(rule_id, index)


class TestPlaintextUrlCredentials(unittest.TestCase):
    """Issue #435: exploit chains must recognize literal passwords in connection URLs."""

    def test_detects_url_passwords_in_dict_and_list_env(self):
        for env in (
            {"DATABASE_URL": "postgres://user:hunter2@db/app"},
            ["DATABASE_URL=postgres://user:hunter2@db/app"],
            {"REDIS_URL": "redis://:hunter2@db:6379"},
        ):
            with self.subTest(env=env):
                found = chains.detect(_stack({
                    "web": {"image": "nginx", "ports": ["80:80"]},
                    "db": {"image": "postgres:16", "environment": env},
                }))
                lateral = [c for c in found if c["chain_id"] == "chain-lateral-to-datastore"]
                self.assertEqual(len(lateral), 1)
                self.assertNotIn("hunter2", str(lateral[0]))

    def test_ignores_placeholder_and_passwordless_urls(self):
        for url in (
            "postgres://user:${DB_PASSWORD}@db/app",
            "postgres://db/app",
            "postgres://user:@db/app",
        ):
            with self.subTest(url=url):
                found = chains.detect(_stack({
                    "web": {"image": "nginx", "ports": ["80:80"]},
                    "db": {"image": "postgres:16", "environment": {"DATABASE_URL": url}},
                }))
                lateral = [c for c in found if c["chain_id"] == "chain-lateral-to-datastore"]
                self.assertEqual(lateral, [])

    URL = "postgres://app:hunter2@db/app"

    def _chains(self, **services):
        found = chains.detect(_stack(services))
        return [(c["chain_id"], c["services"]) for c in found]

    def test_url_credential_belongs_to_the_service_it_opens(self):
        self.assertEqual(self._chains(
            web={"image": "nginx", "ports": ["80:80"]},
            worker={"image": "worker:1", "environment": {"DATABASE_URL": self.URL}},
            db={"image": "postgres:16"},
        ), [("chain-lateral-to-datastore", ["web", "db"])])

    def test_exposed_service_that_holds_the_url_reaches_the_datastore(self):
        self.assertEqual(self._chains(
            web={"image": "web:1", "ports": ["80:80"], "environment": {"DATABASE_URL": self.URL}},
            db={"image": "postgres:16"},
        ), [("chain-lateral-to-datastore", ["web", "db"])])

    def test_public_datastore_with_its_password_in_another_service_is_critical(self):
        found = chains.detect(_stack({
            "app": {"image": "app:1", "environment": {"DATABASE_URL": self.URL}},
            "db": {"image": "postgres:16", "ports": ["5432:5432"]},
        }))
        self.assertEqual(
            [(c["chain_id"], c["severity"], c["services"]) for c in found],
            [("chain-exposed-credentialed-datastore", "CRITICAL", ["db"])],
        )
        self.assertIn("DATABASE_URL of 'app'", found[0]["narrative"])
        self.assertNotIn("hunter2", str(found[0]))

    def test_url_to_a_host_outside_the_stack_is_not_a_chain(self):
        self.assertEqual(self._chains(
            web={"image": "nginx", "ports": ["80:80"]},
            worker={"image": "worker:1", "environment": {
                "DATABASE_URL": "postgres://app:hunter2@db.example.com/app",
            }},
        ), [])

    def test_credential_named_key_with_an_outside_url_stays_with_its_owner(self):
        self.assertEqual(self._chains(
            web={"image": "nginx", "ports": ["80:80"]},
            worker={"image": "worker:1", "environment": {
                "DB_PASSWORD": "postgres://app:hunter2@db.example.com/app",
            }},
        ), [("chain-lateral-to-datastore", ["web", "worker"])])

    def test_url_host_is_matched_by_container_name_alias_and_in_a_host_list(self):
        for url, db in (
            ("postgres://app:hunter2@main-db:5432/app", {"container_name": "main-db"}),
            ("postgres://app:hunter2@pg/app", {"networks": {"default": {"aliases": ["pg"]}}}),
            ("mongodb://app:hunter2@other:27017,db:27017/app", {}),
            ("postgres://app:hunter2@${DB_HOST:-db}/app", {}),
        ):
            with self.subTest(url=url):
                self.assertEqual(self._chains(
                    web={"image": "nginx", "ports": ["80:80"]},
                    worker={"image": "worker:1", "environment": {"DATABASE_URL": url}},
                    db={"image": "postgres:16", **db},
                ), [("chain-lateral-to-datastore", ["web", "db"])])

    def test_network_mode_service_shares_target_networks(self):
            self.assertEqual(self._chains(
                proxy={"image": "nginx", "ports": ["80:80"], "network_mode": "service:web"},
                web={"image": "web:1", "networks": ["backend"]},
                db={"image": "postgres:16", "networks": ["backend"], "environment": {"POSTGRES_PASSWORD": "secret"}},
            ), [("chain-lateral-to-datastore", ["proxy", "db"])])

    def test_network_mode_service_cycle_does_not_recurse(self):
        self.assertEqual(self._chains(
            a={"image": "nginx", "ports": ["80:80"], "network_mode": "service:b"},
            b={"image": "postgres:16", "network_mode": "service:a", "environment": {"POSTGRES_PASSWORD": "secret"}},
        ), [])
