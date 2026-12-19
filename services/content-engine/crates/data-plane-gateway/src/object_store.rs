//! Re-exported shared object store abstractions (FS & SigV4 S3/R2).

pub use files_object_store::{
    build_object_store, validate_object_key, validate_tenant_object_key, BoxStoreFuture,
    FsObjectStore, ObjectStore, ObjectStoreBackendConfig, ObjectStoreError, ObjectStream, S3Config,
    S3ObjectStore, StoredObject, MAX_OBJECT_KEY_BYTES,
};
