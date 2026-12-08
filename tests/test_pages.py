from __future__ import annotations

from fastapi.testclient import TestClient


def test_home_page_renders_with_branding_and_no_external_assets(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]

    html = response.text
    assert "Digital Evidence Integrity &amp; Custody Lab" in html
    assert "أثر" in html
    assert "/static/images/athar-logo-approved.png" in html
    assert "/static/css/athar.css" in html
    assert "/static/js/athar.js" in html

    # Ensure no externally loaded stylesheets, scripts, fonts, or platform branding
    assert "https://" not in html
    assert "http://" not in html


def test_static_brand_logo_and_assets_are_served(client: TestClient) -> None:
    logo_response = client.get("/static/images/athar-logo-approved.png")
    assert logo_response.status_code == 200
    assert logo_response.headers["content-type"].startswith("image/png")
    assert logo_response.content.startswith(b"\x89PNG\r\n\x1a\n")

    css_response = client.get("/static/css/athar.css")
    assert css_response.status_code == 200
    assert "#102C43" in css_response.text
    assert "#A85C2B" in css_response.text
    assert "#C99B60" in css_response.text
    assert "#FBF6EC" in css_response.text
    assert "#24313B" in css_response.text

    js_response = client.get("/static/js/athar.js")
    assert js_response.status_code == 200
    assert "data-health-check" in js_response.text
