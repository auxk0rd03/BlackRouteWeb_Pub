import sqlite3

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.core.audit_log import record_audit_event
from app.core.auth import (
    AuthPrincipal,
    LOGIN_CSRF_COOKIE_NAME,
    ROLE_PERMISSIONS,
    SESSION_COOKIE_NAME,
    authenticate_user,
    change_user_password,
    cookie_secure_flag,
    create_session,
    create_user,
    get_client_ip,
    get_current_principal,
    init_auth_store,
    initialize_first_admin,
    issue_login_csrf_token,
    list_users_for_admin,
    manage_user_account,
    needs_initial_setup,
    require_permission,
    revoke_session,
    verify_csrf,
    verify_login_csrf_token,
)
from app.core.config import resource_path

router = APIRouter()
templates = Jinja2Templates(directory=resource_path("app/templates"))


def _render_login_response(
    request: Request,
    *,
    setup_required: bool,
    error_message: str = "",
    status_message: str = "",
    form_username: str = "",
    form_display_name: str = "",
    form_organization: str = "",
    status_code: int = 200,
):
    form_tok, cookie_val = issue_login_csrf_token()
    title = (
        "Initial Administrator Setup | BlackRoute-Web"
        if setup_required
        else "Operator Authentication | BlackRoute-Web"
    )
    resp = templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "title": title,
            "login_csrf_token": form_tok,
            "setup_required": setup_required,
            "error_message": error_message,
            "status_message": status_message,
            "form_username": form_username,
            "form_display_name": form_display_name,
            "form_organization": form_organization,
        },
        status_code=status_code,
    )
    resp.set_cookie(
        key=LOGIN_CSRF_COOKIE_NAME,
        value=cookie_val,
        httponly=True,
        samesite="strict",
        secure=cookie_secure_flag(),
        path="/",
        max_age=900,
    )
    return resp


def _render_account_response(
    request: Request,
    principal: AuthPrincipal,
    *,
    status_message: str = "",
    error_message: str = "",
    status_code: int = 200,
):
    can_manage_users = "user:manage" in principal.permissions
    users = list_users_for_admin() if can_manage_users else []
    return templates.TemplateResponse(
        request=request,
        name="account.html",
        context={
            "title": "Account & Access Control | BlackRoute-Web",
            "csrf_token": principal.csrf_token,
            "current_user": principal.username,
            "current_role": principal.role,
            "permissions": sorted(principal.permissions),
            "auth_method": principal.auth_method,
            "can_manage_users": can_manage_users,
            "users": users,
            "available_roles": sorted(ROLE_PERMISSIONS.keys()),
            "status_message": status_message,
            "error_message": error_message,
        },
        status_code=status_code,
    )


@router.get("/api/health")
async def health_check():
    """Minimal unauthenticated liveness endpoint for container healthchecks."""
    return {"status": "ok"}


@router.get("/api/auth/setup-status")
async def auth_setup_status():
    """Return whether initial administrator provisioning has been completed."""
    return {"initialized": not needs_initial_setup()}


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, status: str = Query("")):
    setup_needed = needs_initial_setup()
    status_msg = ""
    if status == "signed_out":
        status_msg = "Operator session terminated and token revoked."
    return _render_login_response(
        request,
        setup_required=setup_needed,
        status_message=status_msg,
        form_username="admin" if setup_needed else "",
    )


@router.get("/setup", response_class=HTMLResponse)
async def setup_page(request: Request):
    if not needs_initial_setup():
        return RedirectResponse(url="/login", status_code=303)
    return _render_login_response(
        request,
        setup_required=True,
        form_username="admin",
    )


@router.post("/setup")
async def setup_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
    display_name: str = Form(""),
    organization: str = Form(""),
    csrf_token: str = Form(""),
):
    init_auth_store()
    login_cookie = request.cookies.get(LOGIN_CSRF_COOKIE_NAME)
    if not verify_login_csrf_token(csrf_token, login_cookie):
        record_audit_event(
            actor=username or "anonymous",
            role="none",
            action="SETUP_CSRF_FAILED",
            resource="/setup",
            source_ip=get_client_ip(request),
            outcome="DENY",
        )
        return _render_login_response(
            request,
            setup_required=needs_initial_setup(),
            error_message="Invalid or expired onboarding security token. Please retry.",
            form_username=username,
            form_display_name=display_name,
            form_organization=organization,
            status_code=403,
        )

    if not needs_initial_setup():
        record_audit_event(
            actor=username or "anonymous",
            role="none",
            action="AUTH_INITIAL_SETUP",
            resource="/setup",
            source_ip=get_client_ip(request),
            outcome="DENY",
            details={"reason": "already_initialized"},
        )
        return _render_login_response(
            request,
            setup_required=False,
            error_message="System administrator setup is already complete. Sign in with existing operator credentials.",
            status_code=403,
        )

    if password != confirm_password:
        return _render_login_response(
            request,
            setup_required=True,
            error_message="Password confirmation does not match.",
            form_username=username,
            form_display_name=display_name,
            form_organization=organization,
            status_code=400,
        )

    try:
        user = initialize_first_admin(
            username=username,
            password=password,
            display_name=display_name,
            organization=organization,
            source_ip=get_client_ip(request),
            provisioning_source="web_initial_setup",
        )
    except PermissionError:
        return _render_login_response(
            request,
            setup_required=False,
            error_message="System administrator setup is already complete. Please sign in.",
            status_code=403,
        )
    except ValueError as exc:
        return _render_login_response(
            request,
            setup_required=True,
            error_message=str(exc),
            form_username=username,
            form_display_name=display_name,
            form_organization=organization,
            status_code=400,
        )

    raw_session, _ = create_session(
        user_id=int(user["id"]),
        username=user["username"],
        role=user["role"],
        source_ip=get_client_ip(request),
    )
    resp = RedirectResponse(url="/?onboarding=complete", status_code=303)
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_session,
        httponly=True,
        samesite="strict",
        secure=cookie_secure_flag(),
        path="/",
    )
    resp.delete_cookie(key=LOGIN_CSRF_COOKIE_NAME, path="/")
    resp.delete_cookie(key=LOGIN_CSRF_COOKIE_NAME, path="/login")
    return resp


@router.post("/login")
async def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
):
    setup_needed = needs_initial_setup()
    login_cookie = request.cookies.get(LOGIN_CSRF_COOKIE_NAME)
    if not verify_login_csrf_token(csrf_token, login_cookie):
        record_audit_event(
            actor=username or "anonymous",
            role="none",
            action="LOGIN_CSRF_FAILED",
            resource="/login",
            source_ip=get_client_ip(request),
            outcome="DENY",
        )
        return _render_login_response(
            request,
            setup_required=setup_needed,
            error_message="Invalid or expired login security token. Please retry.",
            form_username=username,
            status_code=403,
        )

    user = authenticate_user(username, password, source_ip=get_client_ip(request))
    if not user:
        err_msg = (
            "No administrator account is provisioned yet. Complete Step 01 Initial Administrator Account Setup above, "
            "or run './launcher.sh init-admin' in your terminal."
            if setup_needed
            else "Invalid credentials or account temporarily locked."
        )
        return _render_login_response(
            request,
            setup_required=setup_needed,
            error_message=err_msg,
            form_username=username,
            status_code=401,
        )

    raw_session, _ = create_session(
        user_id=int(user["id"]),
        username=user["username"],
        role=user["role"],
        source_ip=get_client_ip(request),
    )
    resp = RedirectResponse(url="/", status_code=303)
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_session,
        httponly=True,
        samesite="strict",
        secure=cookie_secure_flag(),
        path="/",
    )
    resp.delete_cookie(key=LOGIN_CSRF_COOKIE_NAME, path="/")
    resp.delete_cookie(key=LOGIN_CSRF_COOKIE_NAME, path="/login")
    return resp


@router.post("/logout")
async def logout_submit(
    request: Request,
    principal: AuthPrincipal = Depends(verify_csrf),
):
    raw_session = request.cookies.get(SESSION_COOKIE_NAME, "")
    revoke_session(raw_session)
    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="AUTH_LOGOUT",
        resource="/logout",
        source_ip=get_client_ip(request),
        outcome="ALLOW",
    )
    resp = RedirectResponse(url="/login?status=signed_out", status_code=303)
    resp.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return resp


@router.get("/ui/account", response_class=HTMLResponse)
async def account_console(
    request: Request,
    principal: AuthPrincipal = Depends(get_current_principal),
):
    return _render_account_response(request, principal)


@router.post("/account/password", response_class=HTMLResponse)
async def account_rotate_password(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    principal: AuthPrincipal = Depends(verify_csrf),
):
    if new_password != confirm_password:
        return _render_account_response(
            request,
            principal,
            error_message="New password confirmation does not match.",
            status_code=400,
        )
    try:
        change_user_password(
            username=principal.username,
            current_password=current_password,
            new_password=new_password,
            keep_session_hash=principal.session_id_hash,
            source_ip=get_client_ip(request),
        )
    except ValueError as exc:
        return _render_account_response(
            request,
            principal,
            error_message=str(exc),
            status_code=400,
        )
    return _render_account_response(
        request,
        principal,
        status_message="Credential rotated with AES-256-GCM sealing. All other active sessions have been revoked.",
    )


@router.post("/account/users", response_class=HTMLResponse)
async def account_create_user(
    request: Request,
    username: str = Form(...),
    role: str = Form("operator"),
    password: str = Form(...),
    confirm_password: str = Form(...),
    display_name: str = Form(""),
    organization: str = Form(""),
    principal: AuthPrincipal = Depends(require_permission("user:manage")),
    _: AuthPrincipal = Depends(verify_csrf),
):
    if password != confirm_password:
        return _render_account_response(
            request,
            principal,
            error_message="Operator password confirmation does not match.",
            status_code=400,
        )
    try:
        create_user(
            username=username,
            password=password,
            role=role,
            display_name=display_name,
            organization=organization,
            created_by=principal.username,
            provisioning_source="admin_console",
        )
    except sqlite3.IntegrityError:
        return _render_account_response(
            request,
            principal,
            error_message=f"Operator username '{username.strip()}' already exists.",
            status_code=400,
        )
    except ValueError as exc:
        return _render_account_response(
            request,
            principal,
            error_message=str(exc),
            status_code=400,
        )

    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="USER_PROVISIONED",
        resource="/account/users",
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={"created_user": username.strip(), "assigned_role": role},
    )
    return _render_account_response(
        request,
        principal,
        status_message=f"Provisioned encrypted operator account '{username.strip()}' with role '{role}'.",
    )


@router.post("/account/users/{user_id}/action", response_class=HTMLResponse)
async def account_user_action(
    user_id: int,
    request: Request,
    action: str = Form(...),
    principal: AuthPrincipal = Depends(require_permission("user:manage")),
    _: AuthPrincipal = Depends(verify_csrf),
):
    try:
        target_username = manage_user_account(
            actor=principal.username,
            target_user_id=user_id,
            action=action,
            source_ip=get_client_ip(request),
        )
    except ValueError as exc:
        return _render_account_response(
            request,
            principal,
            error_message=str(exc),
            status_code=400,
        )
    return _render_account_response(
        request,
        principal,
        status_message=f"Applied '{action}' policy to operator '{target_username}'.",
    )


@router.get("/api/auth/me")
async def get_auth_me(principal: AuthPrincipal = Depends(get_current_principal)):
    return JSONResponse({
        "username": principal.username,
        "role": principal.role,
        "permissions": sorted(principal.permissions),
        "auth_method": principal.auth_method,
    })
