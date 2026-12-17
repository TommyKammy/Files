'use client';

import { TimelineKitPanel } from '@/components/TimelineKitPanel';
import type { ItemTargetType } from '@/lib/files-api/comments-activity';

export function InspectorCommentsPanel({
  itemType,
  itemId,
  tenantId = null,
  currentUserId,
  effectiveRole = 'viewer',
  isPrivilegedAdmin,
}: {
  itemType: ItemTargetType;
  itemId: string;
  tenantId?: string | null;
  currentUserId: string | null;
  effectiveRole?: string | null;
  isPrivilegedAdmin: boolean;
}) {
  return (
    <div data-testid="inspector-comments-panel">
      <TimelineKitPanel
        mode="comments"
        itemType={itemType}
        itemId={itemId}
        tenantId={tenantId}
        currentUserId={currentUserId}
        effectiveRole={effectiveRole}
        isPrivilegedAdmin={isPrivilegedAdmin}
      />
    </div>
  );
}

export function InspectorActivityPanel({
  itemType,
  itemId,
  tenantId = null,
  currentUserId = null,
  effectiveRole = 'viewer',
  isPrivilegedAdmin = false,
}: {
  itemType: ItemTargetType;
  itemId: string;
  tenantId?: string | null;
  currentUserId?: string | null;
  effectiveRole?: string | null;
  isPrivilegedAdmin?: boolean;
}) {
  return (
    <div data-testid="inspector-activity-panel">
      <TimelineKitPanel
        mode="activity"
        itemType={itemType}
        itemId={itemId}
        tenantId={tenantId}
        currentUserId={currentUserId}
        effectiveRole={effectiveRole}
        isPrivilegedAdmin={isPrivilegedAdmin}
      />
    </div>
  );
}
