import { useValues } from 'kea'

import { OpenNotionF07ControlPlane } from './features/OpenNotionF07ControlPlane'
import { OpenNotionF20ControlPlane } from './features/OpenNotionF20ControlPlane'
import { OpenNotionControlPlaneShell } from './OpenNotionControlPlaneShell'
import { usageViewsLogic } from './usageViewsLogic'

export function ProjectUsageReports({ projectId }: { projectId: number }): JSX.Element {
    // The first response sets the session's CSRF cookie. Two first loads can issue competing tokens.
    const { page } = useValues(usageViewsLogic({ projectId }))
    return (
        <>
            <OpenNotionControlPlaneShell projectId={projectId} />
            {page && <OpenNotionF20ControlPlane projectId={projectId} />}
            {page && <OpenNotionF07ControlPlane projectId={projectId} />}
        </>
    )
}
