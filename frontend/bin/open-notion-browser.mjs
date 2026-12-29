// Serve only the shell and production assets locally. API requests go to Django's live test server.
import { chromium } from '@playwright/test'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import { commonConfig, esbuildBuild } from '@posthog/esbuilder'

const outdir = resolve(process.argv[2])
const { url, cookie } = JSON.parse(readFileSync(0, 'utf8'))
if (!existsSync('dist/index.css')) {
    throw new Error('Build the frontend before running the browser test.')
}

await esbuildBuild({
    ...commonConfig,
    bundle: true,
    format: 'esm',
    splitting: true,
    sourcemap: false,
    minify: false,
    entryNames: 'app',
    outdir,
    define: { ...commonConfig.define, __POSTHOG_WORKER_FILES__: '{}' },
    plugins: [
        {
            name: 'use-production-styles',
            setup(builder) {
                builder.onLoad({ filter: /\.(scss|css|less)$/ }, () => ({ loader: 'empty', contents: '' }))
            },
        },
        ...commonConfig.plugins,
    ],
    stdin: {
        resolveDir: process.cwd(),
        loader: 'tsx',
        contents: `
            import { createRoot } from 'react-dom/client'
            import { resetContext } from 'kea'
            import { OpenNotionControlPlaneShell } from './src/scenes/open_notion/OpenNotionControlPlaneShell'

            resetContext({})
            createRoot(document.getElementById('root')).render(<OpenNotionControlPlaneShell projectId={17} />)
        `,
    },
})

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_EXECUTABLE })
try {
    const page = await browser.newPage()
    const errors = []
    page.on('pageerror', (error) => errors.push(error))
    await page.context().addCookies([{ url, name: 'sessionid', value: cookie }])
    await page.route('**/*', async (route) => {
        const target = new URL(route.request().url())
        if (target.origin !== url) {
            return route.abort()
        }
        if (target.pathname === '/open-notion') {
            return route.fulfill({
                contentType: 'text/html',
                body: '<link rel="stylesheet" href="/static/index.css"><div id="root"></div><script type="module" src="/static/app.js"></script>',
            })
        }
        if (target.pathname.startsWith('/static/')) {
            const asset = target.pathname.slice('/static/'.length)
            if (!/^[\w./-]+$/.test(asset) || asset.includes('..')) {
                return route.abort()
            }
            const bundle = resolve(outdir, asset)
            return route.fulfill({ path: existsSync(bundle) ? bundle : resolve('dist', asset) })
        }
        return route.continue()
    })
    const click = (name) => page.getByRole('button', { name, exact: true }).click()
    await page.goto(url + '/open-notion')
    await click('New report')
    await page.getByLabel('Report name').fill('Control plane activity')
    await click('Save report')
    await click('Edit')
    await page.getByLabel('Report name').fill('Report changes')
    await click('Save changes')
    await page.getByText('Report changes', { exact: true }).waitFor()
    await page.reload()
    await page.getByText('Report changes', { exact: true }).waitFor()
    await click('Remove')
    await click('Confirm removal')
    await page.getByText('Create a report to track feature usage.').waitFor()
    await page.context().clearCookies()
    await page.reload()
    await page.getByRole('alert').waitFor()
    if (errors.length) {
        throw new AggregateError(errors, 'Browser errors')
    }
} finally {
    await browser.close()
}
