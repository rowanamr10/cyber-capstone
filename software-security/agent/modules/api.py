"""
Mobile backend & API module (SRS M02-05): BOLA on a REST object.
Reads an OpenAPI spec (or known endpoints) and checks whether an object can be
read without owning it. Verified the same way as IDOR (two-account compare).
"""

from agent.findings import Finding
from agent.modules.base import AttackModule, Context
from agent.verifier import verify_idor


class APIModule(AttackModule):
    name = "api"

    def probe(self, ctx: Context) -> list[Finding]:
        owner_secret = ctx.creds.get("order_secret", "") if ctx.creds else ""

        def read_as(label, object_ref):
            token = ctx.state.get_credential(label, "jwt")
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            return ctx.client.get(f"{ctx.base_url}{object_ref}", headers=headers)

        # user_a tries to read an order object that belongs to user_b
        result = verify_idor(read_as, "/api/Orders/2", "user_b", "user_a", owner_secret)
        return [Finding(
            title="BOLA: API returns an order object to a non-owner",
            module=self.name, target_asset=ctx.target_asset,
            cwe_id="CWE-639", stride_category="Information Disclosure",
            mitre_technique_id="T1190",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            verification=result,
        )]
