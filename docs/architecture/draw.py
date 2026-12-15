"""Draws the LODESTAR architecture diagrams in docs/architecture/ (PNG, rendered by GitHub).

    pip install diagrams==0.25.1      # also needs Graphviz: apt-get install graphviz / brew install graphviz
    python docs/architecture/draw.py

HLD = what runs where and who talks to whom. LLD = subnets, identities, ports, secrets, storage prefixes and
the application modules inside the containers. Azure icons for Azure, AWS icons for AWS, so each cloud team
reads its own vocabulary. The Google Cloud and Kubernetes layouts are in ARCHITECTURE_ANY_CLOUD.md (Mermaid).
SIEM at scale (siem-hld.png, siem-flow.png) is explained in docs/SIEM_AT_SCALE.md.
"""

from __future__ import annotations

from pathlib import Path

from diagrams import Cluster, Diagram, Edge
from diagrams.aws.analytics import KinesisDataStreams
from diagrams.aws.compute import ECR, ElasticContainerServiceService, Fargate
from diagrams.aws.database import RDSPostgresqlInstance
from diagrams.aws.general import Users as AwsUsers
from diagrams.aws.management import Cloudwatch, CloudwatchLogs
from diagrams.aws.ml import Bedrock
from diagrams.aws.network import ALB, NATGateway, Route53
from diagrams.aws.security import ACM, KMS, WAF, IAMRole, SecretsManager
from diagrams.aws.storage import SimpleStorageServiceS3Bucket
from diagrams.azure.analytics import EventHubs
from diagrams.azure.compute import ContainerApps, ContainerRegistries
from diagrams.azure.database import DatabaseForPostgresqlServers
from diagrams.azure.identity import ActiveDirectory, EntraManagedIdentities
from diagrams.azure.ml import CognitiveServices
from diagrams.azure.monitor import LogAnalyticsWorkspaces
from diagrams.azure.network import DNSPrivateZones
from diagrams.azure.security import KeyVaults, Sentinel
from diagrams.azure.storage import BlobStorage
from diagrams.onprem.client import Users
from diagrams.onprem.monitoring import Splunk
from diagrams.onprem.queue import Kafka
from diagrams.programming.flowchart import Database, Decision, Document, PredefinedProcess, StoredData
from diagrams.programming.framework import FastAPI
from diagrams.programming.language import Python
from diagrams.saas.chat import Slack, Teams

OUT = Path(__file__).resolve().parent
GRAPH = {
    "fontsize": "22",
    "fontname": "Helvetica",
    "pad": "0.4",
    "nodesep": "0.55",
    "ranksep": "0.9",
    "splines": "spline",
    "bgcolor": "white",
}
NODE = {"fontsize": "12", "fontname": "Helvetica"}
EDGE = {"fontsize": "10", "fontname": "Helvetica", "color": "#555555"}
SEC = {"bgcolor": "#fdf3f3", "pencolor": "#c0392b"}  # trust boundary
NET = {"bgcolor": "#eef5fb", "pencolor": "#2e86c1"}
APP = {"bgcolor": "#f2f9f1", "pencolor": "#27ae60"}
DATA = {"bgcolor": "#fbf7ee", "pencolor": "#b9770e"}


def label(text: str, color: str = "#555555", style: str = "solid") -> Edge:
    return Edge(label=text, color=color, style=style)


def sources_cluster(title: str = "Security tools (read only)"):
    with Cluster(title, graph_attr={"bgcolor": "#f7f7f7", "pencolor": "#999999"}):
        siem = Sentinel("SIEM / XDR / VM\n(Sentinel, Splunk,\nDefender, Tenable ...)")
        exporters = Python("CSV / JSON exporters\n(PAM, proxy, ZTNA,\nDLP, OT, backup ...)")
        pushers = Python("Webhook senders\n(SOAR, scanners,\nfraud engine)")
    return siem, exporters, pushers


# ---------------------------------------------------------------------------------------------- Azure HLD
def azure_hld() -> None:
    with Diagram(
        "LODESTAR on Azure - high-level design",
        filename=str(OUT / "hld-azure"),
        show=False,
        direction="LR",
        outformat="png",
        graph_attr=GRAPH,
        node_attr=NODE,
        edge_attr=EDGE,
    ):
        people = Users("CISO, analysts,\nexecutives")
        chat = Teams("Teams / Slack\n(ChatOps)")
        siem, exporters, pushers = sources_cluster()
        entra = ActiveDirectory("Microsoft Entra ID\n(OIDC sign-in)")

        with Cluster("Azure subscription - resource group", graph_attr=SEC):
            with Cluster("Virtual network", graph_attr=NET):
                with Cluster("Container Apps environment", graph_attr=APP):
                    api = ContainerApps("API x2-5\n(dashboard, REST,\nwebhooks, MCP)")
                    sched = ContainerApps("Scheduler x1\n(pipeline every 15 min,\nreports)")
                pg = DatabaseForPostgresqlServers("PostgreSQL Flexible\n(private, TLS 1.2+)")
            blob = BlobStorage("Blob Storage\ndrops/ + reports/\n(Entra ID only)")
            kv = KeyVaults("Key Vault\n(secrets as files)")
            mi = EntraManagedIdentities("Managed identity")
            foundry = CognitiveServices("Azure AI Foundry\n(Claude)")
            logs = LogAnalyticsWorkspaces("Log Analytics")
            acr = ContainerRegistries("Container Registry")

        people >> label("HTTPS + API key / SSO") >> api
        people >> label("sign in", style="dashed") >> entra
        chat >> label("signed events") >> api
        pushers >> label("HMAC-signed POST") >> api
        exporters >> label("upload export") >> blob
        siem << label("read-only API pulls") << sched
        sched >> label("read newest export,\npublish reports") >> blob
        api >> label("TLS") >> pg
        sched >> pg
        sched >> label("narrative (optional)", style="dashed") >> foundry
        mi >> label("Key Vault Secrets User", style="dotted") >> kv
        mi >> label("Blob Data Contributor", style="dotted") >> blob
        mi >> label("Cognitive Services User", style="dotted") >> foundry
        mi >> label("AcrPull", style="dotted") >> acr
        api >> label("logs", style="dotted") >> logs
        sched >> Edge(style="dotted") >> logs


# ---------------------------------------------------------------------------------------------- AWS HLD
def aws_hld() -> None:
    with Diagram(
        "LODESTAR on AWS - high-level design",
        filename=str(OUT / "hld-aws"),
        show=False,
        direction="LR",
        outformat="png",
        graph_attr=GRAPH,
        node_attr=NODE,
        edge_attr=EDGE,
    ):
        people = AwsUsers("CISO, analysts,\nexecutives")
        chat = Slack("Slack / Teams\n(ChatOps)")
        siem, exporters, pushers = sources_cluster()
        idp = Users("Your IdP\n(OIDC sign-in)")

        with Cluster("AWS account - region", graph_attr=SEC):
            dns = Route53("Route 53")
            waf = WAF("AWS WAF\n(managed rules,\nrate limits)")
            alb = ALB("Application LB\n(HTTPS, TLS 1.2+)")
            with Cluster("VPC - private subnets", graph_attr=NET):
                with Cluster("ECS on Fargate", graph_attr=APP):
                    api = Fargate("API service x2-5")
                    sched = Fargate("Scheduler service x1")
                rds = RDSPostgresqlInstance("RDS PostgreSQL\n(encrypted, private)")
            s3 = SimpleStorageServiceS3Bucket("S3 bucket\ndrops/ + reports/\n(KMS, TLS only)")
            sm = SecretsManager("Secrets Manager")
            bedrock = Bedrock("Amazon Bedrock\n(Claude)")
            cw = Cloudwatch("CloudWatch")

        people >> dns >> label("HTTPS") >> waf >> alb >> label("8080") >> api
        people >> label("sign in", style="dashed") >> idp
        chat >> label("signed events") >> waf
        pushers >> label("HMAC-signed POST") >> waf
        exporters >> label("PutObject drops/") >> s3
        siem << label("read-only API pulls") << sched
        sched >> label("read newest export,\npublish reports") >> s3
        api >> label("TLS 5432") >> rds
        sched >> rds
        sched >> label("narrative (optional)", style="dashed") >> bedrock
        sm >> label("secrets injected at start", style="dotted") >> api
        sm >> Edge(style="dotted") >> sched
        api >> label("logs, metrics", style="dotted") >> cw
        sched >> Edge(style="dotted") >> cw


# ---------------------------------------------------------------------------------------------- shared LLD part
def app_internals(prefix: str):
    """The application inside each container: same image everywhere, only configuration differs."""
    with Cluster(f"{prefix} container image lodestar:2.5.0 (uid 10001, read-only root, /tmp only)", graph_attr=APP):
        with Cluster("API process (uvicorn / FastAPI)"):
            web = FastAPI("routes: /, /api/*,\n/api/ingest/{domain},\n/mcp/, /metrics")
            auth = Python("auth: API keys, OIDC,\nsessions + CSRF,\nHMAC webhooks,\nsign-in throttle")
        with Cluster("Pipeline (orchestrator, per-org lease lock)"):
            conn = Python("21 connector agents\n(adapters: siem, graph,\ntenable, file_drop, webhook ...)")
            core = Python(
                "core agents: data quality,\ningestion monitor, lifecycle,\nintel, correlation,\nprioritisation, decision"
            )
            rep = Python("reporting + narrative\n(LLM behind grounding check)")
        objs = Python("objstore: file:// s3://\naz:// gs://")
        store = Python("store: PostgreSQL\n(migrations, leases)")
    web >> auth
    conn >> core >> rep
    conn >> objs
    rep >> objs
    core >> store
    web >> store
    return web, conn, rep, objs, store


# ---------------------------------------------------------------------------------------------- AWS LLD
def aws_lld() -> None:
    with Diagram(
        "LODESTAR on AWS - low-level design",
        filename=str(OUT / "lld-aws"),
        show=False,
        direction="LR",
        outformat="png",
        graph_attr=GRAPH | {"ranksep": "1.1"},
        node_attr=NODE,
        edge_attr=EDGE,
    ):
        users = AwsUsers("Users, ChatOps,\nwebhook senders")
        exporters = Python("Export jobs\n(IAM user/role with\ns3:PutObject drops/*)")
        siem = Sentinel("Source APIs\n(SIEM, XDR, VM ...)")

        with Cluster("AWS account (CloudFormation stack deploy/aws/lodestar.yaml)", graph_attr=SEC):
            r53 = Route53("Route 53\nCNAME -> ALB")
            acm = ACM("ACM certificate")
            ecr = ECR("ECR (immutable tags,\nscan on push)")
            with Cluster("VPC", graph_attr=NET):
                with Cluster("Public subnets (2 AZ)"):
                    waf = WAF(
                        "WAF web ACL\n1 /login 100 per 5 min/IP\n2 3000 per 5 min/IP\n3 IP reputation\n"
                        "4 common rules\n5 bad inputs, 6 SQLi"
                    )
                    alb = ALB("ALB  443 (TLS13-1-2)\n80 -> 301 HTTPS\nSG: AllowedCidr")
                    nat = NATGateway("NAT gateway")
                with Cluster("Private subnets (2 AZ)"):
                    with Cluster("ECS cluster (Container Insights)"):
                        api_svc = ElasticContainerServiceService("API service\ndesired 2, rolling,\ncircuit breaker")
                        sch_svc = ElasticContainerServiceService("Scheduler service\ndesired 1, stop-then-start")
                        web, conn, rep, objs, store = app_internals("Task: ")
                    rds = RDSPostgresqlInstance(
                        "RDS PostgreSQL 16\nSG: 5432 from tasks only\nencrypted, backups 14 d,\ndeletion protection"
                    )
            with Cluster("Data and secrets", graph_attr=DATA):
                s3 = SimpleStorageServiceS3Bucket(
                    "S3 data bucket\ndrops/<domain>/*.json|csv\n"
                    "reports/<org>/<date>_<period>.*\n"
                    "SSE-KMS, versioned,\npublic access blocked"
                )
                kms = KMS("KMS (S3 bucket key)")
                sm = SecretsManager("Secrets Manager\nlodestar/app (JSON)\nRDS managed master secret")
            with Cluster("IAM", graph_attr=DATA):
                exec_role = IAMRole("Execution role\nGetSecretValue (2 ARNs)\nECR pull, logs")
                task_role = IAMRole(
                    "Task role\ns3:GetObject drops/*\ns3:Get/PutObject reports/*\nbedrock-mantle (this region)"
                )
            bedrock = Bedrock("Bedrock\nClaude model")
            logs = CloudwatchLogs("/ecs/lodestar\n90-day retention")

        users >> label("HTTPS 443") >> r53 >> waf >> alb
        acm >> label("cert", style="dotted") >> alb
        alb >> label("HTTP 8080 (SG: ALB only)") >> api_svc >> web
        sch_svc >> conn
        conn >> label("HTTPS via NAT") >> nat
        siem << Edge(label="read-only APIs") << nat
        exporters >> s3
        objs >> label("S3 API, TLS") >> s3
        kms >> label("encrypts", style="dotted") >> s3
        store >> label("TLS sslmode=require") >> rds
        rep >> label("SigV4", style="dashed") >> bedrock
        exec_role >> label("pull image", style="dotted") >> ecr
        exec_role >> label("read 2 secrets", style="dotted") >> sm
        task_role >> label("drops read, reports write", style="dotted") >> s3
        task_role >> label("invoke model", style="dotted") >> bedrock
        api_svc >> label("awslogs", style="dotted") >> logs


# ---------------------------------------------------------------------------------------------- Azure LLD
def azure_lld() -> None:
    with Diagram(
        "LODESTAR on Azure - low-level design",
        filename=str(OUT / "lld-azure"),
        show=False,
        direction="LR",
        outformat="png",
        graph_attr=GRAPH | {"ranksep": "1.1"},
        node_attr=NODE,
        edge_attr=EDGE,
    ):
        users = Users("Users, ChatOps,\nwebhook senders")
        exporters = Python("Export jobs\n(Entra ID identity with\nBlob Data Contributor)")
        siem = Sentinel("Source APIs\n(Sentinel, Defender,\nTenable ...)")
        entra = ActiveDirectory("Entra ID\nOIDC app registration")

        with Cluster("Resource group (Bicep deploy/azure/main.bicep)", graph_attr=SEC):
            acr = ContainerRegistries("ACR\n(AcrPull for the identity)")
            mi = EntraManagedIdentities("User-assigned\nmanaged identity")
            with Cluster("VNet 10.40.0.0/16", graph_attr=NET):
                with Cluster("Subnet apps /23 (delegated Microsoft.App/environments,\nservice endpoint Microsoft.Storage)"):
                    with Cluster("Container Apps environment (workload profiles)"):
                        api_app = ContainerApps("lodestar-api\ningress 443 -> 8080\nIP allowlist, 1-5 replicas")
                        sch_app = ContainerApps("lodestar-scheduler\nno ingress, 1 replica")
                        web, conn, rep, objs, store = app_internals("Container: ")
                with Cluster("Subnet postgres /24 (delegated)"):
                    pg = DatabaseForPostgresqlServers("PostgreSQL Flexible 16\nno public endpoint\nTLS 1.2+, backups 14 d")
                dns = DNSPrivateZones("Private DNS zone\n*.private.postgres\n.database.azure.com")
            with Cluster("Data and secrets", graph_attr=DATA):
                blob = BlobStorage(
                    "Storage account (ZRS)\ncontainer lodestar:\ndrops/<domain>/*, reports/<org>/*\n"
                    "shared keys off, VNet + IP rules,\nversioning, soft delete"
                )
                kv = KeyVaults(
                    "Key Vault (RBAC, purge protection)\napi-keys, session-secret,\n"
                    "webhook-secret, metrics-token,\ndb-password"
                )
            foundry = CognitiveServices("AI Foundry\nClaude deployment")
            logs = LogAnalyticsWorkspaces("Log Analytics\n90-day retention")

        users >> label("HTTPS") >> api_app >> web
        users >> label("OIDC", style="dashed") >> entra
        sch_app >> conn
        siem << label("read-only HTTPS") << conn
        exporters >> blob
        objs >> label("Blob API + Entra token") >> blob
        store >> label("TLS 5432 (private DNS)") >> pg
        dns >> label("resolves", style="dotted") >> pg
        rep >> label("Entra token", style="dashed") >> foundry
        kv >> label("secret volume /mnt/secrets", style="dotted") >> api_app
        kv >> Edge(style="dotted") >> sch_app
        mi >> label("Key Vault Secrets User", style="dotted") >> kv
        mi >> label("Blob Data Contributor\n(container scope)", style="dotted") >> blob
        mi >> label("Cognitive Services User", style="dotted") >> foundry
        mi >> label("AcrPull", style="dotted") >> acr
        api_app >> label("console + system logs", style="dotted") >> logs


# ---------------------------------------------------------------------------------------------- SIEM at scale
def siem_hld() -> None:
    """Large SIEM: logs stay in the SIEM; alerts, incidents and summaries come to LODESTAR by pull or by queue."""
    with Diagram(
        "LODESTAR with a large SIEM - alerts in, raw logs stay",
        filename=str(OUT / "siem-hld"),
        show=False,
        direction="LR",
        outformat="png",
        graph_attr=GRAPH,
        node_attr=NODE,
        edge_attr=EDGE,
    ):
        analysts = Users("SOC analysts")
        with Cluster("SIEM trust boundary (logs never leave)", graph_attr=SEC):
            logs = Database("Raw log tables\n(TBs / day)")
            rules = PredefinedProcess("Analytics rules /\ncorrelation searches")
            with Cluster("Microsoft Sentinel", graph_attr=NET):
                sentinel = Sentinel("SecurityAlert\nSecurityIncident\nUsage")
            with Cluster("Splunk Enterprise Security", graph_attr=NET):
                splunk = Splunk("notable index\n(`notable` macro)")
            logs >> label("detect") >> rules
            rules >> sentinel
            rules >> splunk
        with Cluster("Push path (optional, high volume)", graph_attr=DATA):
            eh = EventHubs("Event Hubs\n(Kafka endpoint)")
            kafka = Kafka("Kafka")
            kinesis = KinesisDataStreams("Kinesis")
            drop = BlobStorage("Object storage\n(data export)")
        with Cluster("LODESTAR (read only)", graph_attr=APP):
            pull = Python("sentinel_alerts\nsplunk_alerts\n(snapshot)")
            queue = Python("siem_queue\n(incremental)")
            pipe = PredefinedProcess("OCSF -> privacy ->\ngroup + dedup -> budget")
            agents = Python("Agents: rank,\ncorrelate, decide")
            out = FastAPI("Dashboard, reports,\nMCP get_siem_intake")
        sentinel >> label("KQL summarize\n<= max_groups rows", "#2e86c1") >> pull
        splunk >> label("SPL stats\n<= max_groups rows", "#2e86c1") >> pull
        sentinel >> label("export rule /\nLogic App", "#b9770e", "dashed") >> eh
        sentinel >> label("data export", "#b9770e", "dashed") >> drop
        splunk >> label("alert action / HEC", "#b9770e", "dashed") >> kafka
        splunk >> label("alert action", "#b9770e", "dashed") >> kinesis
        [eh, kafka, kinesis, drop] >> label("alerts only", "#b9770e") >> queue
        [pull, queue] >> pipe >> label("<= max_groups\nfindings per source") >> agents >> out
        out >> label("finding links\nopen the SIEM", "#c0392b", "dashed") >> analysts
        analysts >> label("raw evidence", "#c0392b", "dashed") >> sentinel


def siem_flow() -> None:
    """What happens to volume at each step, and where the data stays."""
    with Diagram(
        "SIEM intake data flow - volume and data residency",
        filename=str(OUT / "siem-flow"),
        show=False,
        direction="LR",
        outformat="png",
        graph_attr=GRAPH,
        node_attr=NODE,
        edge_attr=EDGE,
    ):
        with Cluster("Inside the SIEM (its region, e.g. UAE North; stays there)", graph_attr=SEC):
            raw = Database("Raw events\nbillions / day")
            alerts = Document("Alerts\n10k - 1M / day")
            agg = Decision("Summarize by\nrule, asset, user\n(rolling window)")
            raw >> label("rules") >> alerts >> agg
        with Cluster("Crosses the network", graph_attr=DATA):
            rows = StoredData("<= max_groups + 1\ngrouped rows\n+ 1 summary row")
        with Cluster("LODESTAR", graph_attr=APP):
            ocsf = PredefinedProcess("OCSF 1.3\nDetection 2004 /\nIncident 2005")
            priv = PredefinedProcess("Allow-list,\ncut free text,\npseudonymise users")
            grp = PredefinedProcess("De-duplicate (latest\nstate per alert id),\ngroup, rank, budget")
            findings = Document("Findings with counts,\nsample ids, SIEM links")
            llm = CognitiveServices("Narrative LLM:\naggregated facts only\n(flat token cost)")
        agg >> rows >> ocsf >> priv >> grp >> findings >> llm


if __name__ == "__main__":
    azure_hld()
    aws_hld()
    aws_lld()
    azure_lld()
    siem_hld()
    siem_flow()
    print("wrote", ", ".join(sorted(p.name for p in OUT.glob("*.png"))))
