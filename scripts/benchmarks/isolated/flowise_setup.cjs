// Disposable Flowise 3.1.4 worker. Do not reuse a database or import a saved flow.
const fs = require("node:fs");
const { randomBytes } = require("node:crypto");
const dist = "/opt/tools/node_modules/flowise/dist";
const stage = (name) => fs.writeFileSync("stage", name, { mode: 0o600 });

async function start() {
    stage("load");
    const server = require(dist);
    const source = require(dist + "/DataSource");
    const { AccountService } = require(dist + "/enterprise/services/account.service");
    const { ChatFlow } = require(dist + "/database/entities/ChatFlow");
    const { id, graph, checkScope } = JSON.parse(fs.readFileSync("graph.json", "utf8"));
    stage("database");
    await source.init();
    await server.start();
    const app = server.getInstance();
    stage("nodes");
    for (const name of ["startAgentflow", "agentAgentflow", "chatOpenAI", "customMCP"]) {
        if (!app.nodesPool.componentNodes[name]) throw new Error();
    }
    stage("workspace");
    const { workspace } = await new AccountService().register({
        user: { name: "ProbeBox", email: "probe@example.com", credential: "Pb1!" + randomBytes(24).toString("hex") }
    });
    stage("graph");
    const flows = app.AppDataSource.getRepository(ChatFlow);
    const flow = await flows.save(flows.create({
        id, name: "ProbeBox", type: "AGENTFLOW", workspaceId: workspace.id,
        deployed: true, isPublic: false, flowData: JSON.stringify(graph)
    }));
    if (flow.id !== id) throw new Error();
    if (checkScope === true) {
        // Verify the new private graph in the database before allowing a prediction.
        const saved = await flows.findOneBy({ id });
        if (!saved || saved.workspaceId !== workspace.id || saved.type !== "AGENTFLOW" ||
            saved.deployed !== true || saved.isPublic !== false ||
            saved.flowData !== JSON.stringify(graph)) throw new Error();
        stage("scope_ready");
        return;
    }
    stage("ready");
}

start().catch(() => process.exit(1));
