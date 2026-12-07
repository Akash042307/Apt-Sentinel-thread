"""Versioned Enterprise API v1 router exposing stable /api/v1/* endpoints."""

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.security import get_current_user, require_roles
from ..models.entities import User
from . import alerts as alerts_api
from . import endpoints_v2, enterprise

router = APIRouter(prefix="/api/v1", tags=["Versioned Enterprise API v1"])

router.add_api_route("/tenants/register", enterprise.register_company_tenant, methods=["POST"], status_code=201)
router.add_api_route("/tenants/me", enterprise.get_my_tenant, methods=["GET"])
router.add_api_route("/tenants/users", enterprise.create_tenant_user, methods=["POST"], status_code=201)
router.add_api_route("/tenants/devices", enterprise.list_tenant_devices, methods=["GET"])
router.add_api_route("/tenants/alerts", enterprise.list_tenant_alerts, methods=["GET"])
router.add_api_route("/endpoints", endpoints_v2.list_endpoints_v2, methods=["GET"])
router.add_api_route("/endpoints/{endpoint_id}/revoke", enterprise.revoke_endpoint_device, methods=["POST"])
router.add_api_route("/alerts", alerts_api.list_alerts, methods=["GET"])
router.add_api_route("/playbooks", enterprise.list_defense_playbooks, methods=["GET"])
router.add_api_route("/playbooks", enterprise.create_defense_playbook, methods=["POST"], status_code=201)
router.add_api_route("/playbooks/{playbook_uid}/execute", enterprise.execute_playbook, methods=["POST"])
router.add_api_route("/defense/protect-account", enterprise.protect_compromised_account, methods=["POST"])
router.add_api_route("/defense/protect-account/rollback", enterprise.rollback_account_protection, methods=["POST"])
router.add_api_route("/integrations/elasticsearch/status", enterprise.elasticsearch_status, methods=["GET"])
router.add_api_route("/integrations/elasticsearch/index", enterprise.elasticsearch_index_logs, methods=["POST"])
router.add_api_route("/integrations/elasticsearch/search", enterprise.elasticsearch_search, methods=["GET"])
router.add_api_route("/enterprise/backup", enterprise.create_database_backup, methods=["POST"])
router.add_api_route("/enterprise/backups", enterprise.list_backups, methods=["GET"])
router.add_api_route("/enterprise/security-posture", enterprise.enterprise_security_posture, methods=["GET"])
router.add_api_route("/enterprise/plugins", enterprise.list_enterprise_plugins, methods=["GET"])
router.add_api_route("/enterprise/plugins/{plugin_id}", enterprise.toggle_enterprise_plugin, methods=["PATCH"])
router.add_api_route("/enterprise/rules/versions", enterprise.list_rule_versions, methods=["GET"])
router.add_api_route("/enterprise/rules/versions", enterprise.snapshot_rule_version, methods=["POST"], status_code=201)
router.add_api_route("/enterprise/rules/versions/{version_tag}/rollback", enterprise.rollback_rule_version, methods=["POST"])
router.add_api_route("/enterprise/ml/versions", enterprise.list_ml_versions, methods=["GET"])
router.add_api_route("/enterprise/ml/versions/train", enterprise.train_new_ml_version, methods=["POST"])


@router.get("/health")
def v1_health(_current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    t = enterprise.get_my_tenant(_current_user, db)
    return {"success": True, "apiVersion": "v1", "tenant": t["tenant"]}
