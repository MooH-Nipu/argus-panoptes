"""Routes penyimpanan whitelist dan protect list."""

from typing import Any

from flask import redirect, render_template, request, url_for

import config_store as cfg
from panel_state import login_required


def rules():
    return render_template(
        "rules.html",
        whitelist=cfg.load_whitelist(),
        protect=cfg.load_protect(),
        whitelist_fields=cfg.WHITELIST_FIELDS,
        whitelist_dispositions=cfg.WHITELIST_DISPOSITIONS,
        numeric_fields=cfg.NUMERIC_FIELDS,
        protect_fields=cfg.PROTECT_FIELDS,
    )


def add_whitelist():
    return _handle_rule_add(
        cfg.WHITELIST_FIELDS, cfg.add_whitelist_rule, extra_fields=("disposition",)
    )


def edit_whitelist(index: int):
    rule = {
        field: request.form.get(field, "")
        for field in [*cfg.WHITELIST_FIELDS, "disposition"]
    }
    rule["reason"] = request.form.get("reason", "")
    try:
        cfg.update_whitelist_rule(
            index,
            rule,
            expected_version=request.form.get("expected_version", ""),
        )
    except IndexError:
        return "Whitelist rule not found.", 404
    except (ValueError, cfg.RuleConflictError) as exc:
        status = 409 if isinstance(exc, cfg.RuleConflictError) else 400
        return render_template(
            "rules.html",
            whitelist=cfg.load_whitelist(),
            protect=cfg.load_protect(),
            whitelist_fields=cfg.WHITELIST_FIELDS,
            whitelist_dispositions=cfg.WHITELIST_DISPOSITIONS,
            numeric_fields=cfg.NUMERIC_FIELDS,
            protect_fields=cfg.PROTECT_FIELDS,
            error=str(exc),
        ), status
    return redirect(url_for("rules"))


def delete_whitelist(index: int):
    try:
        cfg.delete_whitelist_rule(index)
    except IndexError:
        return redirect(url_for("rules"))
    return redirect(url_for("rules"))


def add_protect():
    return _handle_rule_add(cfg.PROTECT_FIELDS, cfg.add_protect_rule)


def delete_protect(index: int):
    try:
        cfg.delete_protect_rule(index)
    except IndexError:
        return redirect(url_for("rules"))
    return redirect(url_for("rules"))


def _handle_rule_add(
    fields: list[str], add_fn, extra_fields: tuple[str, ...] = ()
) -> Any:
    rule = {f: request.form.get(f, "") for f in [*fields, *extra_fields]}
    rule["reason"] = request.form.get("reason", "")
    try:
        add_fn(rule)
    except ValueError as exc:
        # Simpel: kembali ke halaman rules. Validasi juga ada di UI.
        return render_template(
            "rules.html",
            whitelist=cfg.load_whitelist(),
            protect=cfg.load_protect(),
            whitelist_fields=cfg.WHITELIST_FIELDS,
            whitelist_dispositions=cfg.WHITELIST_DISPOSITIONS,
            numeric_fields=cfg.NUMERIC_FIELDS,
            protect_fields=cfg.PROTECT_FIELDS,
            error=str(exc),
        )
    return redirect(url_for("rules"))


def register_rules(app):
    for path, view, methods in (
        ("/rules", rules, ["GET"]),
        ("/rules/whitelist/add", add_whitelist, ["POST"]),
        ("/rules/whitelist/edit/<int:index>", edit_whitelist, ["POST"]),
        ("/rules/whitelist/delete/<int:index>", delete_whitelist, ["POST"]),
        ("/rules/protect/add", add_protect, ["POST"]),
        ("/rules/protect/delete/<int:index>", delete_protect, ["POST"]),
    ):
        app.add_url_rule(path, view_func=login_required(view), methods=methods)
