import { describe, expect, it } from 'vitest';
import {
  can,
  capabilitiesForRole,
  FILE_PREVIEW_DIRECT_FILE_ROLES,
  FILE_PREVIEW_FOLDER_ROLES,
  filterFileTargetRoles,
  joinRoles,
  pickStricterClassification,
  synthesizeEffectiveAccess,
} from '../../src/domain/capabilities.js';

describe('@files/api-oltp 8-role capability model', () => {
  it('composes orthogonal non-linear roles without losing upload or preview capabilities', () => {
    expect(joinRoles(['viewer', 'uploader'])).toBe('viewer_uploader');
    expect(joinRoles(['previewer', 'uploader'])).toBe('previewer_uploader');

    const vu = synthesizeEffectiveAccess(['viewer', 'uploader']);
    expect(vu.effectiveRole).toBe('viewer_uploader');
    expect(can(vu.capabilities, 'item.preview')).toBe(true);
    expect(can(vu.capabilities, 'item.download')).toBe(true);
    expect(can(vu.capabilities, 'item.upload_new')).toBe(true);
    expect(can(vu.capabilities, 'item.delete')).toBe(false);

    const uploaderOnly = capabilitiesForRole('uploader');
    expect(can(uploaderOnly, 'item.upload_new')).toBe(true);
    expect(can(uploaderOnly, 'item.preview')).toBe(false);
    expect(can(uploaderOnly, 'item.download')).toBe(false);
  });

  it('strips folder-only advanced roles from direct file role lists and preview role SQL lists', () => {
    expect(
      filterFileTargetRoles(['uploader', 'previewer_uploader', 'viewer_uploader', 'viewer'])
    ).toEqual(['viewer']);
    expect(FILE_PREVIEW_FOLDER_ROLES).not.toContain('uploader');
    expect(FILE_PREVIEW_FOLDER_ROLES).toContain('previewer_uploader');
    expect(FILE_PREVIEW_DIRECT_FILE_ROLES).not.toContain('viewer_uploader');
    expect(FILE_PREVIEW_DIRECT_FILE_ROLES).toContain('previewer');
  });

  it('enforces full classification floor order unset < public < internal < confidential', () => {
    expect(pickStricterClassification('unset', 'public')).toBe('public');
    expect(pickStricterClassification('internal', 'public')).toBe('internal');
    expect(pickStricterClassification('internal', 'confidential')).toBe('confidential');
    expect(pickStricterClassification('public', 'unset')).toBe('public');
  });
});
