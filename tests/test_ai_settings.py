"""AI service settings: keys stay secret, `.env` stays intact, only allowed people can edit."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import httpx
from fastapi.testclient import TestClient

from osint_hub import cli, llm
from osint_hub.config import load_settings
from osint_hub.env_file import update_env_file
from osint_hub.providers import PROVIDERS
from osint_hub.settings_password import (
    ENV_NAME,
    MAX_FAILURES,
    PASS_SECONDS,
    WAIT_SECONDS,
    SettingsLock,
    TooManyAttempts,
    hash_password,
    password_matches,
)
from osint_hub.webapp.app import create_app

SECRET = "sk-test-0123456789"
REAL_CLIENT = httpx.Client


class EnvCase(unittest.TestCase):
    """Runs against a throwaway .env, never the real one."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.env = Path(folder.name) / ".env"
        self.env.write_text("# my keys\nSHODAN_API_KEY=keep-me\n", encoding="utf-8")
        clean = {
            name: value
            for name, value in os.environ.items()
            if not name.startswith(("ANTHROPIC", "OPENAI", "OLLAMA", "CUSTOM_LLM", "MISTRAL", "SETTINGS_PASSWORD"))
        }
        for patch in (
            mock.patch.dict(os.environ, clean, clear=True),
            mock.patch("osint_hub.util.find_env_file", return_value=self.env),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def client(self, host: str = "127.0.0.1", base: str = "http://127.0.0.1") -> TestClient:
        return TestClient(create_app(), base_url=base, client=(host, 5000))


class EnvFileTests(EnvCase):
    def test_keeps_other_lines_and_is_private(self) -> None:
        self.env.write_text("# note\nA=1\nexport B=old\nB=older\nC=3\n", encoding="utf-8")
        update_env_file(self.env, {"B": "new", "D": "x y$z"})
        self.assertEqual(self.env.read_text(encoding="utf-8"), "# note\nA=1\nB=new\nC=3\nD='x y$z'\n")
        self.assertEqual(stat.S_IMODE(self.env.stat().st_mode), 0o600)

    def test_rejects_values_that_could_add_lines(self) -> None:
        before = self.env.read_text(encoding="utf-8")
        for bad in ("a\nEVIL=1", "a'b", "a\\"):
            with self.assertRaises(ValueError):
                update_env_file(self.env, {"A": bad})
        self.assertEqual(self.env.read_text(encoding="utf-8"), before)


class SettingsApiTests(EnvCase):
    def test_save_never_returns_the_key(self) -> None:
        client = self.client()
        saved = client.put("/api/settings/ai/openai", json={"api_key": SECRET, "model": "some-model"})
        self.assertEqual(saved.status_code, 200)
        self.assertTrue(saved.json()["ready"])
        self.assertNotIn(SECRET, saved.text)
        self.assertNotIn(SECRET, client.get("/api/settings/ai").text)
        self.assertIn("SHODAN_API_KEY=keep-me", self.env.read_text(encoding="utf-8"))
        self.assertEqual(load_settings().service("openai").api_key, SECRET)

    def test_partial_update_keeps_key_and_clear_removes_it(self) -> None:
        client = self.client()
        client.put("/api/settings/ai/mistral", json={"api_key": SECRET})
        self.assertTrue(client.put("/api/settings/ai/mistral", json={"model": "m"}).json()["has_key"])
        self.assertFalse(client.put("/api/settings/ai/mistral", json={"api_key": ""}).json()["has_key"])
        self.assertIsNone(load_settings().service("mistral").api_key)

    def test_only_this_machine_can_change_settings(self) -> None:
        with mock.patch.dict(os.environ, {"OSINT_HUB_ALLOW_REMOTE": "1"}):
            other_machine = self.client(host="192.168.1.20", base="http://192.168.1.5")
            rebound_name = self.client(base="http://evil.example")
            for client in (other_machine, rebound_name):
                self.assertFalse(client.get("/api/settings/ai").json()["editable"])
                self.assertEqual(client.put("/api/settings/ai/openai", json={"api_key": SECRET}).status_code, 403)
                self.assertEqual(client.post("/api/settings/ai/openai/check").status_code, 403)
        self.assertNotIn(SECRET, self.env.read_text(encoding="utf-8"))

    def test_password_lets_another_device_change_settings(self) -> None:
        password = "correct horse battery"
        update_env_file(self.env, {ENV_NAME: hash_password(password)})
        self.assertNotIn(password, self.env.read_text(encoding="utf-8"))
        url = "/api/settings/ai"
        with mock.patch.dict(os.environ, {"OSINT_HUB_ALLOW_REMOTE": "1"}):
            client = self.client(host="192.168.1.20", base="http://192.168.1.5")
            before = client.get(url)
            self.assertEqual((before.json()["editable"], before.json()["has_password"]), (False, True))
            self.assertNotIn("scrypt", before.text)
            self.assertEqual(client.post(f"{url}/unlock", json={"password": "wrong"}).status_code, 403)

            token = client.post(f"{url}/unlock", json={"password": password}).json()["pass"]
            unlocked = {"X-Settings-Pass": token}
            self.assertTrue(client.get(url, headers=unlocked).json()["editable"])
            self.assertEqual(client.put(f"{url}/openai", json={"api_key": SECRET}, headers=unlocked).status_code, 200)
            self.assertEqual(load_settings().service("openai").api_key, SECRET)
            for headers in ({}, {"X-Settings-Pass": "made-up"}):
                self.assertEqual(client.put(f"{url}/openai", json={"api_key": ""}, headers=headers).status_code, 403)

            update_env_file(self.env, {ENV_NAME: hash_password("a different password")})
            self.assertEqual(client.put(f"{url}/openai", json={"api_key": ""}, headers=unlocked).status_code, 403)

    def test_unlock_without_a_password_set(self) -> None:
        self.assertEqual(self.client().post("/api/settings/ai/unlock", json={"password": ""}).status_code, 400)

    def test_pass_expires_and_guessing_is_paused(self) -> None:
        stored = hash_password("correct horse battery")
        lock = SettingsLock()
        with mock.patch("osint_hub.settings_password.time.monotonic") as clock:
            clock.return_value = 1000.0
            token = lock.unlock("correct horse battery", stored)
            self.assertTrue(lock.is_open(token, stored))
            clock.return_value += PASS_SECONDS
            self.assertFalse(lock.is_open(token, stored))
            for _ in range(MAX_FAILURES):
                self.assertIsNone(lock.unlock("wrong", stored))
            with self.assertRaises(TooManyAttempts):
                lock.unlock("correct horse battery", stored)
            clock.return_value += WAIT_SECONDS
            self.assertTrue(lock.unlock("correct horse battery", stored))

    def test_password_command(self) -> None:
        with mock.patch("getpass.getpass", side_effect=["correct horse battery", "typo"]):
            self.assertEqual(cli.main(["settings-password"]), 1)
        with mock.patch("getpass.getpass", return_value="short"):
            self.assertEqual(cli.main(["settings-password"]), 1)
        self.assertIsNone(load_settings().settings_password_hash)
        with mock.patch("getpass.getpass", return_value="correct horse battery"):
            self.assertEqual(cli.main(["settings-password"]), 0)
        self.assertTrue(password_matches("correct horse battery", load_settings().settings_password_hash or ""))
        self.assertEqual(cli.main(["settings-password", "--remove"]), 0)
        self.assertIsNone(load_settings().settings_password_hash)

    def test_bad_input(self) -> None:
        client = self.client()
        self.assertEqual(client.put("/api/settings/ai/nope", json={}).status_code, 404)
        self.assertEqual(client.put("/api/settings/ai/openai", json={"api_key": "a b"}).status_code, 400)
        for url in ("file:///etc/passwd", "localhost:1234", "http://"):
            self.assertEqual(client.put("/api/settings/ai/custom", json={"base_url": url}).status_code, 400, url)


class ClientTests(EnvCase):
    def use(self, handler) -> None:
        patch = mock.patch.object(
            llm.httpx, "Client", lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(handler), **kw)
        )
        patch.start()
        self.addCleanup(patch.stop)

    def test_every_shared_client_service_is_called_the_same_way(self) -> None:
        seen: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]})

        self.use(handler)
        services = [item for item in PROVIDERS.values() if item.kind == "openai"]
        env = {"CUSTOM_LLM_BASE_URL": "http://127.0.0.1:9/v1"}
        for item in services:
            env |= {item.key_env: SECRET, item.model_env: "m"}
        with mock.patch.dict(os.environ, env):
            settings = load_settings()
            for item in services:
                self.assertEqual(llm.query_llm("hi", item.id, settings, system="s"), "{}")
        self.assertEqual(len(seen), len(services))
        for request in seen:
            self.assertTrue(request.url.path.endswith("/chat/completions"))
            self.assertEqual(request.headers["authorization"], f"Bearer {SECRET}")
            self.assertEqual(set(json.loads(request.content)), {"model", "messages"})

    def test_check_reports_a_rejected_key_and_lists_models(self) -> None:
        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": SECRET}):
            service = load_settings().service("gemini")
        self.use(lambda _request: httpx.Response(401))
        with self.assertRaisesRegex(RuntimeError, "rejected this key"):
            llm.check_service(PROVIDERS["gemini"], service)
        self.use(lambda _request: httpx.Response(200, json={"data": [{"id": "models/one"}, {"id": "two"}]}))
        self.assertEqual(llm.check_service(PROVIDERS["gemini"], service), ["one", "two"])

    def test_missing_model_says_what_to_do(self) -> None:
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": SECRET}):
            with self.assertRaisesRegex(RuntimeError, "Choose one in Settings"):
                llm.query_llm("hi", "openai", load_settings())

    def ask_claude(self, *replies: tuple[str, str]) -> tuple[str, list[int]]:
        """Run one Claude query against scripted (stop reason, text) replies."""
        limits: list[int] = []
        queue = list(replies)

        def stream(**request):
            limits.append(request["max_tokens"])
            self.assertEqual([item["role"] for item in request["messages"]], ["user"])
            reason, text = queue.pop(0)
            context = mock.MagicMock()
            context.__enter__.return_value.get_final_message.return_value = mock.Mock(
                stop_reason=reason, content=[mock.Mock(text=text)]
            )
            return context

        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": SECRET}), mock.patch("anthropic.Anthropic") as sdk:
            sdk.return_value.messages.stream.side_effect = stream
            return llm.query_llm("hi", "claude", load_settings()), limits

    def test_claude_retries_once_with_more_room(self) -> None:
        text, limits = self.ask_claude(("max_tokens", '{"a": '), ("end_turn", '{"a": 1}'))
        self.assertEqual(text, '{"a": 1}')
        self.assertEqual(limits, [16384, llm.CLAUDE_RETRY_TOKENS])

    def test_claude_failures_are_explained(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "declined"):
            self.ask_claude(("refusal", ""))
        with self.assertRaisesRegex(RuntimeError, "ran out of space"):
            self.ask_claude(("max_tokens", "{"), ("max_tokens", "{"))


if __name__ == "__main__":
    unittest.main()
