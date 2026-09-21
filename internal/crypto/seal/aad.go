// SPDX-License-Identifier: Apache-2.0

package seal

// The AAD builders are the ONLY way to build AAD (guide §8.2 table).
// Callers never concatenate strings themselves. The separator is a literal
// ASCII '|' (0x7c); there is no trailing separator and no whitespace.

// AADEnvSecret binds a sealed env_secret to one deployment. Plaintext:
// {"NAME":"value",...}.
func AADEnvSecret(deploymentID string) []byte {
	return []byte(deploymentID + "|env_secret")
}

// AADRegistryAuth binds a sealed registry credential to one deployment and
// one registry server. Plaintext: {"username":"...","password":"..."}.
func AADRegistryAuth(deploymentID, server string) []byte {
	return []byte(deploymentID + "|registry_auth|" + server)
}

// AADBackupTarget binds a sealed backup-target credential to one target
// name. Plaintext: {"access_key_id":"...","secret_access_key":"..."}.
func AADBackupTarget(targetName string) []byte {
	return []byte("agent|backup_target|" + targetName)
}

// AADRestoreKey binds a sealed restore data key to the new deployment.
// Plaintext: {"kid":"<recipient id>","data_key":"<base64 of 32 bytes>"}.
func AADRestoreKey(newDeploymentID string) []byte {
	return []byte(newDeploymentID + "|restore_key")
}

// AADBackupDataKey binds a manifest data-key wrap to one backup
// (guide §16.2). Used with BackupInfo.
func AADBackupDataKey(deploymentID, backupID string) []byte {
	return []byte(deploymentID + "|" + backupID + "|data_key")
}
