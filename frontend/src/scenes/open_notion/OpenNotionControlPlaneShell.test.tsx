import '@testing-library/jest-dom'

import { act, render, screen } from '@testing-library/react'

import { useMocks } from '~/mocks/jest'
import { initKeaTests } from '~/test/init'

import { OpenNotionControlPlaneShell, formatMicros } from './OpenNotionControlPlaneShell'
import { usageViewsLogic } from './usageViewsLogic'

describe('project usage reports', () => {
    beforeEach(() => {
        useMocks({
            get: {
                '/api/v2/open-notion/projects/17/usage-views/': {
                    can_write: false,
                    items: [
                        {
                            id: 'record-a',
                            name: 'Production traces',
                            feature_id: 'R07-F01',
                            units: '22',
                            cost_usd_micros: '501',
                            version: 1,
                        },
                    ],
                    next_cursor: null,
                },
                '/api/v2/open-notion/projects/18/usage-views/': {
                    can_write: true,
                    items: [],
                    next_cursor: null,
                },
            },
        })
        initKeaTests()
    })

    it('separates projects on navigation and hides writes for readers', async () => {
        const { rerender } = render(<OpenNotionControlPlaneShell projectId={17} />)
        expect(await screen.findByText('Production traces')).toBeVisible()
        expect(screen.getByText('$0.000501')).toBeVisible()
        expect(screen.queryByText('New report')).not.toBeInTheDocument()
        expect(screen.queryByText('Remove')).not.toBeInTheDocument()
        rerender(<OpenNotionControlPlaneShell projectId={18} />)
        expect(await screen.findByText('New report')).toBeVisible()
        expect(screen.queryByText('Production traces')).not.toBeInTheDocument()
    })

    it('clears the last report and retry payload when access is revoked', async () => {
        render(<OpenNotionControlPlaneShell projectId={17} />)
        expect(await screen.findByText('Production traces')).toBeVisible()
        const logic = usageViewsLogic({ projectId: 17 })
        act(() => logic.actions.failed('Sign in again', true))
        expect(screen.getByRole('alert')).toHaveTextContent('Sign in again')
        expect(screen.queryByText('Production traces')).not.toBeInTheDocument()
        expect(logic.values.pending).toBeNull()
    })

    it('preserves microdollar precision beyond the JS safe integer limit', () => {
        expect(formatMicros('9007199254740993')).toBe('$9007199254.740993')
    })
})
