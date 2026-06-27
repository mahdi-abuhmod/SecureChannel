from securechannel.app import gui


def test_gui_module_imports_and_demo_channels_work():
    client, server = gui.make_demo_channels()

    record = client.encrypt_message(b"gui smoke test")
    received = server.decrypt_message(record)

    assert received.plaintext == b"gui smoke test"
    assert gui.APP_TITLE == "SecureChannel GUI Bonus"
    assert callable(gui.main)
