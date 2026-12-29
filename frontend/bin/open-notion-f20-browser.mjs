// Serve only the shell and production assets locally. API requests go to Django's live test server.
import { chromium } from '@playwright/test'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import { commonConfig, esbuildBuild } from '@posthog/esbuilder'

const outdir = resolve(process.argv[2])
const { url, cookie } = JSON.parse(readFileSync(0, 'utf8'))
const stylesheet = JSON.parse(readFileSync('dist/preload-manifest.json', 'utf8')).css
if (!/^static\/index(?:-[A-Z0-9]+)?\.css$/.test(stylesheet) || !existsSync(resolve('dist', stylesheet.slice(7)))) {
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
            import { OpenNotionF20ControlPlane } from './src/scenes/open_notion/features/OpenNotionF20ControlPlane'

            resetContext({})
            createRoot(document.getElementById('root')).render(<OpenNotionF20ControlPlane projectId={17} />)
        `,
    },
})

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_EXECUTABLE })
try {
    const page = await browser.newPage()
    const errors = []
    const keys = []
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
                body: `<link rel="stylesheet" href="/${stylesheet}"><div id="root"></div><script type="module" src="/static/app.js"></script>`,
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
        if (route.request().method() === 'POST') {
            keys.push(route.request().headers()['idempotency-key'])
            if (keys.length === 1) {
                const response = await route.fetch()
                if (response.status() !== 201) {
                    throw new Error('Create failed before simulating a lost response')
                }
                return route.abort()
            }
        }
        return route.continue()
    })
    const click = (name) => page.getByRole('button', { name, exact: true }).click()
    await page.goto(url + '/open-notion')
    await page.getByText('No records in this project.').waitFor()
    await click('Create record')
    await click('Retry')
    await click('Mark reviewed')
    await page.getByText('reviewed', { exact: true }).waitFor()
    if (keys.length !== 2 || !keys[0] || keys[0] !== keys[1]) {
        throw new Error('Create retry lost its original key')
    }
    await page.reload()
    await page.getByText('reviewed', { exact: true }).waitFor()
    await click('Remove')
    await click('Confirm removal')
    await page.getByText('No records in this project.').waitFor()
    await page.context().clearCookies()
    await page.reload()
    await page.getByRole('alert').waitFor()
    if (await page.getByRole('button', { name: 'Create record' }).count()) {
        throw new Error('Revoked users must not see the write action')
    }
    if (errors.length) {
        throw new AggregateError(errors, 'Browser errors')
    }
} finally {
    await browser.close()
}
