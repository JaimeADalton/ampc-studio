"""Real Chromium journeys against the local service and HTTP interface.

Run with AMPC_CHROMIUM_EXECUTABLE=/absolute/path/to/chromium pytest -q -m browser.
Screenshots and a machine-readable observation record go to output/playwright.
The browser binary is a test dependency, not part of the application runtime.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path

import pytest

CHROMIUM = os.environ.get("AMPC_CHROMIUM_EXECUTABLE")
pytestmark = [pytest.mark.browser, pytest.mark.skipif(not CHROMIUM, reason="AMPC_CHROMIUM_EXECUTABLE no configurado")]
ARTIFACTS = Path(__file__).resolve().parents[1] / "output" / "playwright"


def issue_recovery_key(page):
    from playwright.sync_api import expect

    field = page.locator("#password")
    expect(field).to_have_attribute("readonly", "")
    page.locator("#generate-password").click()
    expect(field).to_have_value(re.compile(r"^[0-9a-f]{64}$"))
    expect(page.locator("#submit")).to_be_disabled()
    return field.input_value()


@pytest.mark.parametrize("blocked", ["access", "write"])
def test_blocked_session_storage_keeps_session_functional(blocked):
    from playwright.sync_api import expect, sync_playwright

    from ampc_studio import web

    server = web.create_server()
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    errors = []
    injections = {
        "access": "Object.defineProperty(window, 'sessionStorage', {get(){throw new DOMException('Storage disabled', 'SecurityError');}})",
        "write": "Storage.prototype.setItem = () => {throw new DOMException('Storage disabled', 'SecurityError');}; Storage.prototype.removeItem = () => {throw new DOMException('Storage disabled', 'SecurityError');};",
    }
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=CHROMIUM, headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"])
            page = browser.new_page()
            page.add_init_script(injections[blocked])
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(server.url)
            expect(page.locator("#upload-limit")).to_contain_text("MiB")
            expect(page.locator("#session-storage-note")).to_be_visible()
            assert "token=" in page.url
            page.locator("#file-input").set_input_files({"name": "sesion.bin", "mimeType": "application/octet-stream", "buffer": b"sesion sin almacenamiento"})
            key = issue_recovery_key(page)
            page.locator("#confirm-password").fill(key)
            expect(page.locator("#submit")).to_be_enabled()
            page.locator("#submit").click()
            expect(page.locator("#status-title")).to_have_text("Tu archivo está cifrado", timeout=45000)
            page.reload()
            expect(page.locator("#status-title")).to_have_text("Tu archivo está cifrado")
            expect(page.locator("#download")).to_be_visible()
            assert "token=" in page.url
            page.locator(".brand").click()
            expect(page.locator("#workspace")).to_be_focused()
            assert "token=" in page.url
            page.reload()
            expect(page.locator("#status-title")).to_have_text("Tu archivo está cifrado")
            page.locator(".skip").focus()
            page.keyboard.press("Enter")
            expect(page.locator("#workspace")).to_be_focused()
            assert "token=" in page.url
            page.reload()
            expect(page.locator("#status-title")).to_have_text("Tu archivo está cifrado")
            page.locator(".close-app").click()
            page.locator("#confirm-close").click()
            expect(page.locator("#session-label")).to_have_text("Sesión cerrada")
            expect(page.locator("#session-storage-note")).to_be_hidden()
            assert "token=" not in page.url
            assert server._close_complete.wait(timeout=10)
            assert not server.state.workspace.exists()
            assert errors == []
            browser.close()
    finally:
        server.close_application()
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    destination = ARTIFACTS / "storage-disabled.json"
    report = json.loads(destination.read_text()) if destination.exists() else {}
    report.setdefault("checks", {})[blocked] = {"status": "passed", "encryption": True, "reload": True,
        "fragment_kept_until_close": True, "navigation_keeps_reload": True, "shutdown_cleanup": True, "javascript_errors": errors}
    report["status"] = "passed"
    report["run_at_utc"] = datetime.now(UTC).isoformat()
    destination.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


@pytest.mark.parametrize("action", ["clear", "expire", "close", "restore"])
def test_authenticated_trace_is_discarded_on_revocation(action):
    from playwright.sync_api import expect, sync_playwright

    from ampc_studio import format6, web

    plain = b"Prueba de privacidad con datos sinteticos"
    encrypted = BytesIO()
    key = format6.RecoveryKey()
    format6.encrypt_stream(BytesIO(plain), encrypted, key)
    server = web.create_server()
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()

    def show_first_recovered_block(page):
        expect(page.locator("#status-title")).to_have_text("Archivo recuperado correctamente", timeout=45000)
        with page.expect_response("**/blocks/0/0") as trace:
            page.locator("#film-block").evaluate(
                "(element) => { element.value = 1; element.dispatchEvent(new Event('change')); }",
            )
        assert trace.value.ok
        assert bytes.fromhex(trace.value.json()["plain"])[16:] == plain[:12]
        expect(page.locator("#film-play")).to_have_text("Pausar")
        page.locator("#film-play").click()
        page.get_by_role("button", name="Recuperado", exact=True).click()
        expect(page.locator("#film-scene")).to_have_text("Recuperado")
        assert page.locator("#film-canvas").evaluate("canvas => canvas.width > 0")

    def assert_discarded(page):
        expect(page.locator("#job-panel")).to_be_hidden(timeout=7000)
        expect(page.locator("#film-canvas")).to_have_js_property("width", 0)
        expect(page.locator("#film-canvas")).to_have_js_property("height", 0)

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=CHROMIUM, headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"])
            context = browser.new_context()
            page = context.new_page()
            page.goto(server.url)
            page.locator("#tab-decrypt").click()
            page.locator("#file-input").set_input_files({"name": "datos.ampc", "mimeType": "application/octet-stream",
                                                        "buffer": encrypted.getvalue()})
            page.locator("#password").fill(key.text)
            page.locator("#submit").click()
            show_first_recovered_block(page)

            if action == "clear":
                pending = []

                def hold_block(route):
                    pending.append((route, route.fetch()))

                page.route("**/blocks/0/1", hold_block)
                with page.expect_request("**/blocks/0/1"):
                    page.locator("#film-block").evaluate(
                        "(element) => { element.value = 2; element.dispatchEvent(new Event('change')); }",
                    )
                other = context.new_page()
                other.goto(server.url)
                other.locator("#clear").click()
                expect(other.locator("#job-panel")).to_be_hidden()
                assert_discarded(page)
                route, response = pending.pop()
                assert response.ok
                with page.expect_response("**/blocks/0/1"):
                    route.fulfill(response=response)
            elif action == "expire":
                with server.state.lock:
                    assert server.state.job
                    server.state.job.last_access = time.monotonic() - web.RESULT_TTL_SECONDS - 1
                    server.state.expire()
            elif action == "restore":
                page.evaluate("dispatchEvent(new PageTransitionEvent('pagehide', {persisted: true}))")
                assert_discarded(page)
                server.state.clear()
                with page.expect_response("**/api/config"):
                    page.evaluate("dispatchEvent(new PageTransitionEvent('pageshow', {persisted: true}))")
            else:
                other = context.new_page()
                other.goto(server.url)
                show_first_recovered_block(other)
                page.locator(".close-app").click()
                page.locator("#confirm-close").click()
                expect(page.locator("#session-label")).to_have_text("Sesión cerrada")
                expect(other.locator("#session-label")).to_have_text("Sesión cerrada")
                assert_discarded(other)
            assert_discarded(page)
            browser.close()
    finally:
        server.close_application()


def test_real_browser_journeys(tmp_path):
    from playwright.sync_api import expect, sync_playwright

    from ampc_studio import web

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    server = web.create_server()
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    workspace = server.state.workspace
    observations = {"engine": "Chromium", "tests": [], "external_requests": [], "javascript_errors": [], "console_errors": []}
    observations["run_at_utc"] = datetime.now(UTC).isoformat()
    plain = bytes(range(256)) * 256 + "Prueba de recuperación exacta, ñ y €".encode()
    checks = observations["tests"]
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=CHROMIUM, headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"])
        observations["browser_version"] = browser.version
        context = browser.new_context(viewport={"width": 1280, "height": 1000}, accept_downloads=True, locale="es-ES")
        page = context.new_page()
        page.on("pageerror", lambda error: observations["javascript_errors"].append(str(error)))
        page.on("console", lambda message: observations["console_errors"].append(message.text) if message.type == "error" else None)
        page.on("request", lambda request: observations["external_requests"].append(request.url) if not request.url.startswith(server.origin + "/") and not request.url.startswith(("data:", "blob:")) else None)
        try:
            page.goto(server.url)
            expect(page.locator("#upload-limit")).to_contain_text("MiB")
            expect(page.locator("#alert")).to_be_hidden()
            expect(page).to_have_title("AMPC Studio · Protección de archivos")
            assert "token=" not in page.url
            expect(page.get_by_role("tab")).to_have_count(3)
            expect(page.get_by_role("combobox")).to_have_count(0)
            page.screenshot(path=str(ARTIFACTS / "desktop-initial.png"), full_page=True)
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            checks.append("Desktop 1280 px: interfaz completa, sesión autorizada y sin desbordamiento horizontal")

            page.locator("#tab-encrypt").focus()
            page.keyboard.press("ArrowRight")
            expect(page.locator("#tab-decrypt")).to_have_attribute("aria-selected", "true")
            page.keyboard.press("End")
            expect(page.locator("#tab-verify")).to_have_attribute("aria-selected", "true")
            page.keyboard.press("Home")
            expect(page.locator("#tab-encrypt")).to_have_attribute("aria-selected", "true")
            checks.append("Pestañas accesibles por teclado con flechas, Inicio y Fin")

            page.locator("#file-input").set_input_files({"name": "prueba-ñ.bin", "mimeType": "application/octet-stream", "buffer": plain})
            key = issue_recovery_key(page)
            page.locator("#confirm-password").fill(key)
            expect(page.locator("#submit")).to_be_enabled()
            page.locator("#confirm-password").fill("confirmación diferente")
            expect(page.locator("#input-feedback")).to_contain_text("no coincide")
            expect(page.locator("#submit")).to_be_disabled()
            page.locator("#confirm-password").fill(key)
            page.locator("#submit").click()
            expect(page.locator("#status-title")).to_have_text("Tu archivo está cifrado", timeout=45000)
            expect(page.locator("#flow-live")).to_have_text("El motor ha terminado")
            page.emulate_media(reduced_motion="reduce")
            with page.expect_response("**/blocks/0/0") as trace:
                page.locator("#film-block").evaluate(
                    "(element) => { element.value = 1; element.dispatchEvent(new Event('change')); }",
                )
            assert trace.value.ok
            page.get_by_role("button", name="12 rondas", exact=True).click()
            expect(page.locator("#film-scene")).to_have_text("12 rondas")
            expect(page.locator("#film-caption")).to_contain_text("forman una rueda")
            for scene, caption in (("Semillas", "la cadena nace"), ("Mezcla Feistel", "se une a los demás"), ("Archivo .ampc", "en orden inverso")):
                page.get_by_role("button", name=scene, exact=True).click()
                expect(page.locator("#film-scene")).to_have_text(scene)
                expect(page.locator("#film-caption")).to_contain_text(caption)
            expect(page.locator("#password")).to_have_value("")
            expect(page.locator("#confirm-password")).to_have_value("")
            assert key not in page.evaluate("JSON.stringify({...sessionStorage})")
            assert key not in page.evaluate("JSON.stringify({...localStorage})")
            with page.expect_download() as download_info:
                page.locator("#download").click()
            encrypted_download = download_info.value
            encrypted_file = tmp_path / "cifrado.ampc"
            encrypted_download.save_as(encrypted_file)
            assert encrypted_download.suggested_filename == "prueba-ñ.bin.ampc"
            encrypted = encrypted_file.read_bytes()
            assert encrypted.startswith(b"AMPCPRO6")
            checks.append("Cifrado real protegido, descarga binaria y contraseña ausente de almacenamiento del navegador")

            page.reload()
            expect(page.locator("#status-title")).to_have_text("Tu archivo está cifrado")
            expect(page.locator("#download")).to_be_visible()
            checks.append("Recarga de sesión y resultado recuperable sin conservar contraseña")
            page.screenshot(path=str(ARTIFACTS / "desktop-completed.png"), full_page=True)

            page.locator("#tab-decrypt").click()
            pending_clear = []

            def delay_clear(route):
                pending_clear.append(route)

            page.route("**/api/jobs/*/clear", delay_clear)
            with page.expect_request("**/api/jobs/*/clear"):
                page.locator("#file-input").set_input_files(encrypted_file)
            page.locator("#password").fill(key)
            expect(page.locator("#submit")).to_be_disabled()
            pending_clear[0].continue_()
            page.unroute("**/api/jobs/*/clear", delay_clear)
            expect(page.locator("#file-name")).to_have_text("cifrado.ampc")
            expect(page.locator("#password")).to_have_value(key)
            page.locator("#submit").click()
            expect(page.locator("#status-title")).to_have_text("Archivo recuperado correctamente", timeout=45000)
            expect(page.locator("#flow-live")).to_have_text("El motor ha terminado")
            with page.expect_response("**/blocks/0/0") as trace:
                page.locator("#film-block").evaluate(
                    "(element) => { element.value = 1; element.dispatchEvent(new Event('change')); }",
                )
            assert trace.value.ok
            page.get_by_role("button", name="12 rondas", exact=True).click()
            expect(page.locator("#film-scene")).to_have_text("12 rondas")
            expect(page.locator("#film-caption")).to_contain_text("recorre las rondas al revés")
            with page.expect_download() as download_info:
                page.locator("#download").click()
            recovered_file = tmp_path / "recuperado.bin"
            download_info.value.save_as(recovered_file)
            assert recovered_file.read_bytes() == plain
            checks.append("Animación del primer bloque en cifrado y descifrado, con control manual y movimiento reducido")
            checks.append("La limpieza demorada del resultado anterior conserva la contraseña recién introducida")
            checks.append("Descifrado real: coincidencia exacta de cada byte, incluidos binario y UTF-8")

            # Same file / next operation reuses a selected File: a prior result
            # must be cleared without losing the newly entered password.
            page.locator("#tab-verify").click()
            page.locator("#password").fill(key)
            page.locator("#submit").click()
            expect(page.locator("#status-title")).to_have_text("Verificación completa correcta", timeout=45000)
            expect(page.locator("#download")).to_be_hidden()
            checks.append("Verificación completa sin descarga; operación consecutiva con el mismo archivo")

            page.locator("#tab-decrypt").click()
            page.locator("#password").fill("0" * 64)
            page.locator("#submit").click()
            expect(page.locator("#status-title")).to_have_text("La operación no se ha completado", timeout=45000)
            expect(page.locator("#download")).to_be_hidden()
            assert not server.state.job.directory.exists()
            checks.append("Contraseña incorrecta: error controlado, sin descarga y temporales retirados")

            page.locator("#clear").click()
            expect(page.locator("#job-panel")).to_be_hidden()

            page.locator("#tab-encrypt").click()
            page.locator("#file-input").set_input_files({"name": "cancelable.bin", "mimeType": "application/octet-stream", "buffer": b"X" * (16 * 1024 * 1024)})
            page.locator("#confirm-password").fill(issue_recovery_key(page))
            page.locator("#submit").click()
            expect(page.locator("#status-title")).to_have_text("Cifrando tu archivo…", timeout=45000)
            page.locator("#cancel").click()
            expect(page.locator("#status-title")).to_have_text("Operación cancelada", timeout=45000)
            expect(page.locator("#download")).to_be_hidden()
            assert not server.state.job.directory.exists()
            checks.append("Cancelación real de 16 MiB: sin resultado parcial ni temporales del trabajo")
            page.locator("#clear").click()

            page.set_viewport_size({"width": 390, "height": 844})
            expect(page.locator("#mobile-close")).to_be_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.screenshot(path=str(ARTIFACTS / "mobile-initial.png"), full_page=True)
            page.locator(".mobile-tools [data-dialog='security-dialog']").click()
            expect(page.locator("#security-dialog")).to_be_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.screenshot(path=str(ARTIFACTS / "mobile-security.png"), full_page=True)
            page.keyboard.press("Escape")
            expect(page.locator("#security-dialog")).to_be_hidden()
            page.locator(".mobile-tools [data-dialog='help-dialog']").click()
            expect(page.locator("#help-dialog")).to_be_visible()
            page.locator("#help-dialog .dialog-footer button").click()
            checks.append("Móvil 390 px: sin desbordamiento, ayuda, seguridad y cierre accesibles")

            page.locator("#mobile-close").click()
            page.locator("#confirm-close").click()
            expect(page.locator("#session-label")).to_have_text("Sesión cerrada")
            worker.join(timeout=10)
            assert not worker.is_alive()
            assert server._close_complete.wait(timeout=10)
            assert not workspace.exists()
            checks.append("Cierre desde el navegador: servidor detenido y espacio temporal retirado")
            assert observations["external_requests"] == []
            assert observations["javascript_errors"] == []
            assert observations["console_errors"] == []
            observations["status"] = "passed"
        finally:
            context.close()
            browser.close()
            server.close_application()
            ARTIFACTS.joinpath("observations.json").write_text(json.dumps(observations, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
