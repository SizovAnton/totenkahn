import base64
import hashlib


def report_policy(*, search=False):
    scripts = "'none'"
    if search:
        from reporting.html_report import render_event_search

        code = render_event_search().split("<script>", 1)[1].split("</script>", 1)[0]
        digest = base64.b64encode(hashlib.sha256(code.encode("utf-8")).digest()).decode(
            "ascii"
        )
        scripts = f"'sha256-{digest}'"
    return (
        '<meta http-equiv="Content-Security-Policy" content="'
        f"default-src 'none'; script-src {scripts}; style-src 'unsafe-inline'; "
        "base-uri 'none'; form-action 'none'"
        '">'
    )


STATIC_POLICY = report_policy()
