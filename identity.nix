# Convert the `identity` option to the string that the edit/renc wrappers use.
lib: identity:
# Copy a path in the flake source to the store, so that the wrappers depend on it.
# Keep any other path as a string: it can be a private key, and the store is
# world-readable.
if builtins.isPath identity && lib.path.hasStorePathPrefix identity then
  builtins.path {
    path = identity;
    # The file name can contain characters that a store path cannot.
    name = "vaultix-identity";
  }
else
  toString identity
