import React, { useState } from 'react'

export interface OpenNotionFeatureDescriptor {
    featureId: string
    title: string
    endpoint: string
    slugEndpoint: string
}

export const OpenNotionControlPlaneShell: React.FC<{ features?: OpenNotionFeatureDescriptor[] }> = ({
    features = [],
}) => {
    const [selectedId, setSelectedId] = useState<string>(features[0]?.featureId ?? '')
    return (
        <section data-attr="open-notion-control-plane-shell" style={{ padding: 20 }}>
            <h1>Open-Notion Production Control Plane</h1>
            <p>
                Shared zero-collision mount shell for isolated R07-F01 through R07-F80 control planes.
                Active registered modules: {features.length}
            </p>
            {features.length > 0 && (
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 16 }}>
                    {features.map((feat) => (
                        <button
                            key={feat.featureId}
                            type="button"
                            onClick={() => setSelectedId(feat.featureId)}
                            aria-pressed={selectedId === feat.featureId}
                        >
                            {feat.featureId}: {feat.title}
                        </button>
                    ))}
                </div>
            )}
        </section>
    )
}
