import { useValues } from 'kea'

import { OpenNotionF02ControlPlane } from './features/OpenNotionF02ControlPlane'
import { OpenNotionControlPlaneShell } from './OpenNotionControlPlaneShell'
import { usageViewsLogic } from './usageViewsLogic'

export function ProjectUsageReports({ projectId }: { projectId: number }): JSX.Element {
    // The first response sets the session's CSRF cookie. Two first loads can issue competing tokens.
    const { page } = useValues(usageViewsLogic({ projectId }))
    return (
        <>
            <OpenNotionControlPlaneShell projectId={projectId} />
            {page && <OpenNotionF02ControlPlane projectId={projectId} />}
        </>
    )
}
