// Run from a patched checkout of remnawave/node 3.4.6 after npm ci.
// Calls the real version reader, process service and health response (no Docker or live node).
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const local = require('node:module').createRequire(path.resolve('package.json'));
const ts = local('typescript');
require.extensions['.ts'] = (mod, filename) => {
    const { outputText } = ts.transpileModule(fs.readFileSync(filename, 'utf8'), {
        compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022,
            experimentalDecorators: true, esModuleInterop: true },
    });
    mod._compile(outputText, filename);
};
local('tsconfig-paths').register({ baseUrl: process.cwd(), paths: local('./tsconfig.json').compilerOptions.paths });
const { XrayProcessService } = local('./src/modules/xray-core/xray-process.service.ts');
const { XrayService } = local('./src/modules/xray-core/xray.service.ts');
const { readCoreVersion } = local('./src/common/utils/read-core-version.ts');

(async () => {
    const [, , v45, v46, xray] = process.argv;
    assert.ok(v45 && v46 && xray, 'expected paths to v45, v46 and stock Xray');
    const service = Object.create(XrayService.prototype);
    service.xrayProcess = new XrayProcessService();
    service.isXrayOnline = true;
    for (const [file, expected] of [[v45, 'xrust-v45'], [v46, 'xrust-v46'], [v45, 'xrust-v45'],
        [xray, (await readCoreVersion(xray)).semver]]) {
        XrayProcessService.CORE_LINK = path.resolve(file);
        await service.refreshXrayVersion();
        const health = await service.getNodeHealthCheck();
        assert.equal(health.response.xrayVersion, expected);
        assert.equal(service.getXrayInfo().version, expected);
        console.log('healthcheck.xrayVersion:', expected);
    }
})().catch(err => { console.error(err); process.exitCode = 1; });
