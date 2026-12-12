package oidc //nolint:testpackage

import (
	"context"
	"log"
	"time"
)

var (
	Export_appleConfigurationURI     = appleConfigurationURI
	Export_googleConfigurationURI    = googleConfigurationURI
	Export_makeADB2CConfigurationURI = makeADB2CConfigurationURI
)

func CheckCache(v *Verifier, cfguri string) bool {
	v.muMeta.RLock()
	entry, ok := v.metaCache[cfguri]
	v.muMeta.RUnlock()

	if !ok {
		log.Printf("metaCache: %s not found in cache", cfguri)
		return false
	}

	return v.jwkCache.IsRegistered(context.Background(), entry.meta.JWKSURI)
}

func SetMetaCacheConfigForTest(v *Verifier, ttl time.Duration, maxEntries int) {
	v.muMeta.Lock()
	v.metaTTL = ttl
	v.maxMetaCache = maxEntries
	v.muMeta.Unlock()
}

func StoreMetadataForTest(v *Verifier, cfguri string, meta *ProviderMetadata, now time.Time) {
	v.muMeta.Lock()
	v.storeMetadataLocked(cfguri, meta, now)
	v.muMeta.Unlock()
}

func MetaCacheKeys(v *Verifier) []string {
	v.muMeta.RLock()
	defer v.muMeta.RUnlock()

	keys := make([]string, 0, len(v.metaCache))
	for k := range v.metaCache {
		keys = append(keys, k)
	}

	return keys
}
