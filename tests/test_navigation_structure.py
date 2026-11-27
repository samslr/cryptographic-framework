def test_dashboard_uses_three_academic_navigation_sections(client):
    response = client.get("/")
    assert response.status_code == 200
    html = response.get_data(as_text=True)

    assert "Core Cryptographic Modules" in html
    assert "Advanced Security Features" in html
    assert "System Tools &amp; Analytics" in html

    assert "Symmetric Encryption Module" in html
    assert "Asymmetric Encryption &amp; Digital Signature Module" in html
    assert "Hashing &amp; Integrity Verification Module" in html
    assert "Key Management &amp; Storage Module" in html

    assert "Threat Monitoring" in html
    assert "Secure File Vault" in html
    assert "Algorithm Recommender" in html
    assert "Post-Quantum Cryptography" in html
    assert "Crypto Benchmarks" in html
    assert "System Architecture" in html
    assert "Audit Trail &amp; Logs" in html


def test_supporting_dashboard_headers_have_no_module_numbers(client):
    response = client.get("/")
    html = response.get_data(as_text=True)

    assert "MODULE 05" not in html
    assert "MODULE 06" not in html
    assert "MODULE 07" not in html
    assert "MODULE 08" not in html
    assert "MODULE 09" not in html
    assert "MODULE 10" not in html
