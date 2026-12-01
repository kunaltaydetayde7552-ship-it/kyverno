package gpol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/go-logr/logr"
	"github.com/kyverno/kyverno/api/kyverno"
	"github.com/kyverno/kyverno/pkg/background/common"
	"github.com/kyverno/kyverno/pkg/clients/dclient"
	reportutils "github.com/kyverno/kyverno/pkg/utils/report"
	restmapperutils "github.com/kyverno/kyverno/pkg/utils/restmapper"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	watchTools "k8s.io/client-go/tools/watch"
)

type Resource struct {
	Name      string
	Namespace string
	Hash      string
	Labels    map[string]string
	Data      *unstructured.Unstructured
	// PolicyKey is the verified canonical owner used by restored legacy resources.
	PolicyKey string
	// ServerSideApply records that the generating policy uses server-side apply, so sync
	// writes to this downstream apply what the policy generated instead of replacing it.
	ServerSideApply bool
}

type WatchManager struct {
	// clients
	client dclient.Interface

	// mapper
	restMapper meta.RESTMapper

	// dynamicWatchers references the GVR of the generated resources to the corresponding watcher.
	// It contains cluster-scoped watchers. Namespaced watchers live in
	// namespacedWatchers, keyed by both GVR and namespace.
	dynamicWatchers    map[schema.GroupVersionResource]*watcher
	namespacedWatchers map[watcherKey]*watcher
	// policyRefs maps the policy name to the set of generated resources.
	policyRefs           map[string][]schema.GroupVersionResource
	namespacedPolicyRefs map[string][]watcherKey
	sourcePolicyRefs     map[string][]watcherKey
	sourceTriggerRefs    map[string]map[string]map[watcherKey]struct{}
	// refCount tracks the number of policies that generates the same resource.
	refCount           map[schema.GroupVersionResource]int
	namespacedRefCount map[watcherKey]int
	sourceRefCount     map[watcherKey]int
	// unmappedAcknowledged keeps UID-qualified acknowledged writes independently
	// of GVR discovery and watch registration until they are cached.
	unmappedAcknowledged map[string]map[types.UID]Resource
	// pendingGenerates tracks, per policy/trigger, generate writes that are being
	// applied but are not yet reflected in the metadata cache. See BeginGenerate.
	pendingGenerates map[string]*pendingGenerate

	log  logr.Logger
	lock sync.Mutex
}

type watcher struct {
	watcher       watch.Interface
	metadataCache map[types.UID]Resource
}

// watcherKey identifies a dynamic watcher. Cluster-scoped resources use an
// empty namespace; namespaced resources are isolated by their namespace.
type watcherKey struct {
	gvr       schema.GroupVersionResource
	namespace string
}

type watcherRef struct {
	key     watcherKey
	watcher *watcher
}

func NewWatchManager(log logr.Logger, client dclient.Interface) *WatchManager {
	restMapper, err := restmapperutils.GetRESTMapper(client)
	if err != nil || restMapper == nil {
		log.Error(err, "failed to get RESTMapper, falling back to default mapper")
		restMapper = meta.NewDefaultRESTMapper(nil)
	}
	return &WatchManager{
		log:                  log,
		client:               client,
		restMapper:           restMapper,
		dynamicWatchers:      map[schema.GroupVersionResource]*watcher{},
		namespacedWatchers:   map[watcherKey]*watcher{},
		policyRefs:           map[string][]schema.GroupVersionResource{},
		namespacedPolicyRefs: map[string][]watcherKey{},
		sourcePolicyRefs:     map[string][]watcherKey{},
		sourceTriggerRefs:    map[string]map[string]map[watcherKey]struct{}{},
		refCount:             map[schema.GroupVersionResource]int{},
		namespacedRefCount:   map[watcherKey]int{},
		sourceRefCount:       map[watcherKey]int{},
		pendingGenerates:     map[string]*pendingGenerate{},
		unmappedAcknowledged: map[string]map[types.UID]Resource{},
	}
}

func (wm *WatchManager) watcherFor(key watcherKey) *watcher {
	if key.namespace == "" {
		return wm.dynamicWatchers[key.gvr]
	}
	if watcher := wm.namespacedWatchers[key]; watcher != nil {
		return watcher
	}
	// Keep compatibility with older in-memory WatchManager fixtures which
	// populate dynamicWatchers directly for namespaced test objects. Production
	// registrations always use namespacedWatchers for namespaced REST mappings.
	return wm.dynamicWatchers[key.gvr]
}

func (wm *WatchManager) policyWatcherRefs(policyName string) []watcherRef {
	var refs []watcherRef
	for _, gvr := range wm.policyRefs[policyName] {
		if watcher := wm.dynamicWatchers[gvr]; watcher != nil {
			refs = append(refs, watcherRef{key: watcherKey{gvr: gvr}, watcher: watcher})
		}
	}
	for _, key := range wm.namespacedPolicyRefs[policyName] {
		if watcher := wm.namespacedWatchers[key]; watcher != nil {
			refs = append(refs, watcherRef{key: key, watcher: watcher})
		}
	}
	return refs
}

func (wm *WatchManager) watcherRefsForGVR(gvr schema.GroupVersionResource) []watcherRef {
	var refs []watcherRef
	if watcher := wm.dynamicWatchers[gvr]; watcher != nil {
		refs = append(refs, watcherRef{key: watcherKey{gvr: gvr}, watcher: watcher})
	}
	for key, watcher := range wm.namespacedWatchers {
		if key.gvr == gvr && watcher != nil {
			refs = append(refs, watcherRef{key: key, watcher: watcher})
		}
	}
	return refs
}

func (wm *WatchManager) removeWatcherRef(ref watcherRef) {
	if ref.key.namespace == "" {
		if wm.refCount[ref.key.gvr] > 0 {
			wm.refCount[ref.key.gvr]--
		}
		if wm.refCount[ref.key.gvr] <= 0 {
			if watcher := wm.dynamicWatchers[ref.key.gvr]; watcher != nil {
				if watcher.watcher != nil {
					watcher.watcher.Stop()
				}
				delete(wm.dynamicWatchers, ref.key.gvr)
			}
			delete(wm.refCount, ref.key.gvr)
		}
		return
	}
	if wm.namespacedRefCount[ref.key] > 0 {
		wm.namespacedRefCount[ref.key]--
	}
	if wm.namespacedRefCount[ref.key] <= 0 && wm.sourceRefCount[ref.key] <= 0 {
		if watcher := wm.namespacedWatchers[ref.key]; watcher != nil {
			if watcher.watcher != nil {
				watcher.watcher.Stop()
			}
			delete(wm.namespacedWatchers, ref.key)
		}
		delete(wm.namespacedRefCount, ref.key)
	}
}

func (wm *WatchManager) removeSourceWatcherRef(policyName string, key watcherKey) {
	refs := wm.sourcePolicyRefs[policyName]
	kept := refs[:0]
	for _, existing := range refs {
		if existing != key {
			kept = append(kept, existing)
		}
	}
	if len(kept) == 0 {
		delete(wm.sourcePolicyRefs, policyName)
	} else {
		wm.sourcePolicyRefs[policyName] = kept
	}
	if wm.sourceRefCount[key] > 0 {
		wm.sourceRefCount[key]--
	}
	if wm.sourceRefCount[key] <= 0 {
		delete(wm.sourceRefCount, key)
		if wm.namespacedRefCount[key] <= 0 {
			if watcher := wm.namespacedWatchers[key]; watcher != nil {
				if watcher.watcher != nil {
					watcher.watcher.Stop()
				}
				delete(wm.namespacedWatchers, key)
			}
		}
	}
}

func (wm *WatchManager) removeSourceWatcherOwnership(policyName, triggerKey string, key watcherKey) {
	byTrigger := wm.sourceTriggerRefs[policyName]
	owners := byTrigger[triggerKey]
	if _, found := owners[key]; !found {
		return
	}
	delete(owners, key)
	if len(owners) == 0 {
		delete(byTrigger, triggerKey)
	}
	if len(byTrigger) == 0 {
		delete(wm.sourceTriggerRefs, policyName)
	}

	if wm.sourceRefCount[key] > 0 {
		wm.sourceRefCount[key]--
	}
	if wm.sourceRefCount[key] > 0 {
		return
	}
	delete(wm.sourceRefCount, key)
	refs := wm.sourcePolicyRefs[policyName]
	kept := refs[:0]
	for _, existing := range refs {
		if existing != key {
			kept = append(kept, existing)
		}
	}
	if len(kept) == 0 {
		delete(wm.sourcePolicyRefs, policyName)
	} else {
		wm.sourcePolicyRefs[policyName] = kept
	}
	if wm.namespacedRefCount[key] <= 0 {
		if watcher := wm.namespacedWatchers[key]; watcher != nil {
			if watcher.watcher != nil {
				watcher.watcher.Stop()
			}
			delete(wm.namespacedWatchers, key)
		}
	}
}

func sourceTriggerKey(trigger *kyverno.ResourceSpec) string {
	if trigger == nil {
		return ""
	}
	// Namespace is intentionally omitted so a re-evaluation of the same
	// logical trigger can retire its old source namespace when it moves.
	return trigger.APIVersion + "\x00" + trigger.Kind + "\x00" + trigger.Name
}

func (wm *WatchManager) reconcileSourceWatcherRefs(policyName string, trigger *kyverno.ResourceSpec, desired map[watcherKey]struct{}) {
	if trigger == nil {
		for triggerKey, refs := range wm.sourceTriggerRefs[policyName] {
			for key := range refs {
				wm.removeSourceWatcherOwnership(policyName, triggerKey, key)
			}
		}
		for _, key := range append([]watcherKey(nil), wm.sourcePolicyRefs[policyName]...) {
			wm.removeSourceWatcherRef(policyName, key)
		}
		delete(wm.sourceTriggerRefs, policyName)
		return
	}
	triggerKey := sourceTriggerKey(trigger)
	if wm.sourceTriggerRefs == nil {
		wm.sourceTriggerRefs = map[string]map[string]map[watcherKey]struct{}{}
	}
	byTrigger := wm.sourceTriggerRefs[policyName]
	if byTrigger == nil {
		byTrigger = map[string]map[watcherKey]struct{}{}
		wm.sourceTriggerRefs[policyName] = byTrigger
	}
	previous := byTrigger[triggerKey]
	for key := range previous {
		if _, keep := desired[key]; !keep {
			wm.removeSourceWatcherOwnership(policyName, triggerKey, key)
		}
	}
	if len(desired) == 0 {
		delete(byTrigger, triggerKey)
	} else {
		byTrigger[triggerKey] = desired
	}
	if len(byTrigger) == 0 {
		delete(wm.sourceTriggerRefs, policyName)
	}
}

func (wm *WatchManager) addSourceWatcher(policyName string, resource *unstructured.Unstructured, gvr schema.GroupVersionResource, namespace string) error {
	return wm.addSourceWatcherForTrigger(policyName, "", resource, gvr, namespace)
}

func (wm *WatchManager) addSourceWatcherForTrigger(policyName, triggerKey string, resource *unstructured.Unstructured, gvr schema.GroupVersionResource, namespace string) error {
	if namespace == "" {
		return nil
	}
	key := watcherKey{gvr: gvr, namespace: namespace}
	if wm.namespacedWatchers == nil {
		wm.namespacedWatchers = map[watcherKey]*watcher{}
	}
	if wm.sourcePolicyRefs == nil {
		wm.sourcePolicyRefs = map[string][]watcherKey{}
	}
	if wm.sourceRefCount == nil {
		wm.sourceRefCount = map[watcherKey]int{}
	}
	if wm.sourceTriggerRefs == nil {
		wm.sourceTriggerRefs = map[string]map[string]map[watcherKey]struct{}{}
	}
	if wm.sourceTriggerRefs[policyName] == nil {
		wm.sourceTriggerRefs[policyName] = map[string]map[watcherKey]struct{}{}
	}
	if wm.sourceTriggerRefs[policyName][triggerKey] == nil {
		wm.sourceTriggerRefs[policyName][triggerKey] = map[watcherKey]struct{}{}
	}
	addedOwnership := false
	if _, found := wm.sourceTriggerRefs[policyName][triggerKey][key]; !found {
		wm.sourceTriggerRefs[policyName][triggerKey][key] = struct{}{}
		addedOwnership = true
		wm.sourceRefCount[key]++
		alreadyReferenced := false
		for _, existing := range wm.sourcePolicyRefs[policyName] {
			if existing == key {
				alreadyReferenced = true
				break
			}
		}
		if !alreadyReferenced {
			wm.sourcePolicyRefs[policyName] = append(wm.sourcePolicyRefs[policyName], key)
		}
	}
	existing := wm.namespacedWatchers[key]
	if existing != nil && existing.watcher != nil {
		return nil
	}
	source := resource.DeepCopy()
	source.SetNamespace(namespace)
	if source.GetResourceVersion() == "" {
		source.SetResourceVersion("0")
	}
	metadataCache := map[types.UID]Resource{}
	if existing != nil {
		metadataCache = existing.metadataCache
	}
	w, err := wm.startWatcherWithCache(source, gvr, namespace, metadataCache)
	if err != nil {
		delete(metadataCache, source.GetUID())
		if addedOwnership {
			wm.removeSourceWatcherOwnership(policyName, triggerKey, key)
		}
		return err
	}
	delete(w.metadataCache, source.GetUID())
	wm.namespacedWatchers[key] = w
	return nil
}

func (wm *WatchManager) removePolicyWatcherRef(policyName string, key watcherKey) {
	if key.namespace == "" {
		refs := wm.policyRefs[policyName]
		kept := refs[:0]
		for _, existing := range refs {
			if existing != key.gvr {
				kept = append(kept, existing)
			}
		}
		if len(kept) == 0 {
			delete(wm.policyRefs, policyName)
		} else {
			wm.policyRefs[policyName] = kept
		}
		return
	}
	refs := wm.namespacedPolicyRefs[policyName]
	kept := refs[:0]
	for _, existing := range refs {
		if existing != key {
			kept = append(kept, existing)
		}
	}
	if len(kept) == 0 {
		delete(wm.namespacedPolicyRefs, policyName)
	} else {
		wm.namespacedPolicyRefs[policyName] = kept
	}
}

// pendingGenerate is an open generate window for one policy/trigger pair.
type pendingGenerate struct {
	count int
	// skipped holds the latest event handleUpdate ignored per downstream while
	// the window was open, so it can be re-checked when the window closes.
	skipped map[types.UID]skippedUpdate
}

type skippedUpdate struct {
	gvr       schema.GroupVersionResource
	namespace string
	obj       *unstructured.Unstructured
}

// generateKey identifies a canonical policy/trigger pair. Namespace/name
// disambiguates a namespaced policy from a same-name cluster policy.
func generateKey(policyName string, triggerUID types.UID) string {
	return policyName + "/" + string(triggerUID)
}

// BeginGenerate marks a generate write for the given policy name and trigger UID
// as in flight, so handleUpdate does not revert a hash mismatch on that
// trigger's downstream while the watcher cache is catching up. The returned
// function closes the window and reverts any edit skipped inside it. It is
// ref-counted and safe to call more than once.
func (wm *WatchManager) BeginGenerate(policyName string, triggerUID types.UID) func() {
	key := generateKey(policyName, triggerUID)
	wm.lock.Lock()
	if wm.pendingGenerates == nil {
		wm.pendingGenerates = map[string]*pendingGenerate{}
	}
	pending := wm.pendingGenerates[key]
	if pending == nil {
		pending = &pendingGenerate{skipped: map[types.UID]skippedUpdate{}}
		wm.pendingGenerates[key] = pending
	}
	pending.count++
	wm.lock.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			wm.lock.Lock()
			defer wm.lock.Unlock()
			pending.count--
			if pending.count > 0 {
				return
			}
			if wm.pendingGenerates[key] == pending {
				delete(wm.pendingGenerates, key)
			}
			for uid, s := range pending.skipped {
				watcher := wm.watcherFor(watcherKey{gvr: s.gvr, namespace: s.namespace})
				if watcher == nil {
					continue
				}
				if cached, ok := watcher.metadataCache[uid]; ok && cached.Hash != "" && cached.Hash != reportutils.CalculateResourceHash(*s.obj) {
					wm.revertDownstream(watcher, uid, s.obj)
				}
			}
		})
	}
}

// SyncWatchers reconciles the watchers and the metadata cache with the resources
// generated by the given policy for the given trigger. It is invoked on a
// per-trigger evaluation, so stale downstream deletion is scoped to that trigger:
// resources generated by the same policy for other triggers are left untouched.
// A nil trigger matches all resources of the policy. useServerSideApply is the policy's
// setting, recorded on each downstream for the writes sync makes to it later.
func (wm *WatchManager) SyncWatchers(policyName string, trigger *kyverno.ResourceSpec, generatedResources []*unstructured.Unstructured, useServerSideApply bool) error {
	return wm.registerWatchers(policyName, trigger, generatedResources, useServerSideApply, true)
}

// AddWatchers tracks acknowledged partial writes without pruning resources
// which may still be desired by later, unevaluated generation expressions.
func (wm *WatchManager) AddWatchers(policyName string, trigger *kyverno.ResourceSpec, generatedResources []*unstructured.Unstructured, useServerSideApply bool) error {
	return wm.registerWatchers(policyName, trigger, generatedResources, useServerSideApply, false)
}

func (wm *WatchManager) registerWatchers(policyName string, trigger *kyverno.ResourceSpec, generatedResources []*unstructured.Unstructured, useServerSideApply bool, reconcile bool) error {
	wm.lock.Lock()
	defer wm.lock.Unlock()

	logger := wm.log
	if wm.dynamicWatchers == nil {
		wm.dynamicWatchers = map[schema.GroupVersionResource]*watcher{}
	}
	if wm.policyRefs == nil {
		wm.policyRefs = map[string][]schema.GroupVersionResource{}
	}
	if wm.refCount == nil {
		wm.refCount = map[schema.GroupVersionResource]int{}
	}
	if wm.namespacedWatchers == nil {
		wm.namespacedWatchers = map[watcherKey]*watcher{}
	}
	if wm.namespacedPolicyRefs == nil {
		wm.namespacedPolicyRefs = map[string][]watcherKey{}
	}
	if wm.namespacedRefCount == nil {
		wm.namespacedRefCount = map[watcherKey]int{}
	}
	if wm.sourcePolicyRefs == nil {
		wm.sourcePolicyRefs = map[string][]watcherKey{}
	}
	if wm.sourceRefCount == nil {
		wm.sourceRefCount = map[watcherKey]int{}
	}
	if wm.sourceTriggerRefs == nil {
		wm.sourceTriggerRefs = map[string]map[string]map[watcherKey]struct{}{}
	}
	// Keep the original references separate from newly registered ones: only
	// a full successful reconciliation may prune GVRs that are no longer desired.
	// rememberGVR below persists new references immediately, including when a
	// later resource mapping or watch setup fails.
	oldGVRs := append([]schema.GroupVersionResource(nil), wm.policyRefs[policyName]...)
	oldNamespacedKeys := append([]watcherKey(nil), wm.namespacedPolicyRefs[policyName]...)
	// Retain every acknowledged UID first: RESTMapping can fail at any
	// position, so later objects must not disappear when iteration aborts.
	if wm.unmappedAcknowledged == nil {
		wm.unmappedAcknowledged = make(map[string]map[types.UID]Resource)
	}
	if wm.unmappedAcknowledged[policyName] == nil {
		wm.unmappedAcknowledged[policyName] = make(map[types.UID]Resource)
	}
	for _, res := range generatedResources {
		if res == nil || res.GetUID() == "" {
			continue
		}
		wm.unmappedAcknowledged[policyName][res.GetUID()] = Resource{
			Name: res.GetName(), Namespace: res.GetNamespace(),
			Labels: res.GetLabels(), Data: res, PolicyKey: policyName,
		}
	}
	// Persist the GVR reference as soon as an acknowledged downstream is
	// cached. A later RESTMapping/watch error must not make that first
	// registration invisible to policy-deletion cleanup.
	rememberGVR := func(gvr schema.GroupVersionResource) {
		for _, existing := range wm.policyRefs[policyName] {
			if existing == gvr {
				return
			}
		}
		wm.policyRefs[policyName] = append(wm.policyRefs[policyName], gvr)
		wm.refCount[gvr]++
	}
	rememberNamespacedKey := func(key watcherKey) {
		for _, existing := range wm.namespacedPolicyRefs[policyName] {
			if existing == key {
				return
			}
		}
		wm.namespacedPolicyRefs[policyName] = append(wm.namespacedPolicyRefs[policyName], key)
		wm.namespacedRefCount[key]++
	}
	newGVRs := make(map[schema.GroupVersionResource]bool)
	newNamespacedKeys := make(map[watcherKey]bool)
	desiredSourceKeys := make(map[watcherKey]struct{})
	// A served-version change may use a different GVR for the same
	// Kubernetes object. Never delete a UID that is still desired.
	desiredUIDs := make(map[types.UID]struct{}, len(generatedResources))
	for _, resource := range generatedResources {
		if resource.GetUID() != "" {
			desiredUIDs[resource.GetUID()] = struct{}{}
		}
	}
	if !reconcile {
		// Retain existing GVR ownership and watcher caches for an incomplete
		// evaluation. Repeated partial retries must not double-count refs.
		for _, gvr := range wm.policyRefs[policyName] {
			newGVRs[gvr] = true
		}
		for _, key := range wm.namespacedPolicyRefs[policyName] {
			newNamespacedKeys[key] = true
		}
	}
	// start a new watcher for each generated resource
	for _, resource := range generatedResources {
		gvk := resource.GroupVersionKind()
		mapping, err := wm.restMapper.RESTMapping(gvk.GroupKind(), gvk.Version)
		if err != nil {
			return fmt.Errorf("failed to map gvk to gvr %s (%v)", gvk, err)
		}

		gvr := mapping.Resource
		logger.V(2).Info("processing generated resource", "gvr", gvr, "name", resource.GetName())
		if mapping.Scope != nil && mapping.Scope.Name() == meta.RESTScopeNameNamespace {
			if trigger != nil && trigger.Namespace != "" {
				sourceKey := watcherKey{gvr: gvr, namespace: trigger.Namespace}
				desiredSourceKeys[sourceKey] = struct{}{}
				if err := wm.addSourceWatcherForTrigger(policyName, sourceTriggerKey(trigger), resource, gvr, trigger.Namespace); err != nil {
					return err
				}
			}
			key := watcherKey{gvr: gvr, namespace: resource.GetNamespace()}
			newNamespacedKeys[key] = true
			if existing := wm.namespacedWatchers[key]; existing != nil {
				existing.metadataCache[resource.GetUID()] = Resource{
					Name:            resource.GetName(),
					Namespace:       resource.GetNamespace(),
					Labels:          resource.GetLabels(),
					Hash:            reportutils.CalculateResourceHash(*resource),
					Data:            resource,
					ServerSideApply: useServerSideApply,
					PolicyKey:       policyName,
				}
				rememberNamespacedKey(key)
				delete(wm.unmappedAcknowledged[policyName], resource.GetUID())
				if existing.watcher != nil {
					logger.V(2).Info("watcher already exists for GVR and namespace", "gvr", gvr, "namespace", resource.GetNamespace())
					continue
				}
				logger.V(2).Info("restarting watcher for GVR and namespace", "gvr", gvr, "namespace", resource.GetNamespace())
				w, err := wm.startWatcherWithCache(resource, gvr, resource.GetNamespace(), existing.metadataCache)
				if err != nil {
					return err
				}
				wm.namespacedWatchers[key] = w
				continue
			}

			metadataCache := map[types.UID]Resource{
				resource.GetUID(): {
					Name:            resource.GetName(),
					Namespace:       resource.GetNamespace(),
					Labels:          resource.GetLabels(),
					Hash:            reportutils.CalculateResourceHash(*resource),
					Data:            resource,
					ServerSideApply: useServerSideApply,
					PolicyKey:       policyName,
				},
			}
			wm.namespacedWatchers[key] = &watcher{metadataCache: metadataCache}
			rememberNamespacedKey(key)
			delete(wm.unmappedAcknowledged[policyName], resource.GetUID())
			w, err := wm.startWatcherWithCache(resource, gvr, resource.GetNamespace(), metadataCache)
			if err != nil {
				return err
			}
			wm.namespacedWatchers[key] = w
			continue
		}
		newGVRs[gvr] = true

		// if an entry for this GVR exists, update cache and ensure the watcher is running
		if existing := wm.dynamicWatchers[gvr]; existing != nil {
			existing.metadataCache[resource.GetUID()] = Resource{
				Name:            resource.GetName(),
				Namespace:       resource.GetNamespace(),
				Labels:          resource.GetLabels(),
				Hash:            reportutils.CalculateResourceHash(*resource),
				Data:            resource,
				ServerSideApply: useServerSideApply,
				PolicyKey:       policyName,
			}
			rememberGVR(gvr)
			delete(wm.unmappedAcknowledged[policyName], resource.GetUID())
			if existing.watcher != nil {
				logger.V(2).Info("watcher already exists for GVR", "gvr", gvr)
				continue
			}
			logger.V(2).Info("restarting watcher for GVR", "gvr", gvr)
			w, err := wm.startWatcherWithCache(resource, gvr, "", existing.metadataCache)
			if err != nil {
				return err
			}
			wm.dynamicWatchers[gvr] = w
			continue
		}

		// Cache an acknowledged write *before* starting the watch. A watch
		// setup error must not make it invisible to same-process cleanup.
		metadataCache := map[types.UID]Resource{
			resource.GetUID(): {
				Name:            resource.GetName(),
				Namespace:       resource.GetNamespace(),
				Labels:          resource.GetLabels(),
				Hash:            reportutils.CalculateResourceHash(*resource),
				Data:            resource,
				ServerSideApply: useServerSideApply,
				PolicyKey:       policyName,
			},
		}
		wm.dynamicWatchers[gvr] = &watcher{metadataCache: metadataCache}
		rememberGVR(gvr)
		delete(wm.unmappedAcknowledged[policyName], resource.GetUID())
		w, err := wm.startWatcherWithCache(resource, gvr, "", metadataCache)
		if err != nil {
			return err
		}
		wm.dynamicWatchers[gvr] = w
	}
	if reconcile {
		wm.reconcileSourceWatcherRefs(policyName, trigger, desiredSourceKeys)
	} else if trigger != nil && len(desiredSourceKeys) > 0 {
		triggerKey := sourceTriggerKey(trigger)
		if wm.sourceTriggerRefs[policyName] == nil {
			wm.sourceTriggerRefs[policyName] = map[string]map[watcherKey]struct{}{}
		}
		if wm.sourceTriggerRefs[policyName][triggerKey] == nil {
			wm.sourceTriggerRefs[policyName][triggerKey] = map[watcherKey]struct{}{}
		}
		for key := range desiredSourceKeys {
			wm.sourceTriggerRefs[policyName][triggerKey][key] = struct{}{}
		}
	}

	// New GVRs were already counted when their cache entries were registered.
	// Re-counting here would double-count the same policy's ownership.

	// process old watchers that are not in the new gvr list.
	// it means that this trigger's evaluation no longer generates those resources.
	for _, oldGVR := range oldGVRs {
		if _, found := newGVRs[oldGVR]; !found {
			// delete the old resources generated by this policy for this trigger
			if oldWatcher, exists := wm.dynamicWatchers[oldGVR]; exists {
				var uidsToDelete []types.UID
				for uid, resource := range oldWatcher.metadataCache {
					// identify resources managed by this specific policy and trigger via labels
					if !matchesResourcePolicy(resource, policyName) {
						continue
					}
					if trigger != nil && resource.Labels[common.GenerateTriggerUIDLabel] != string(trigger.UID) {
						continue
					}
					if _, desired := desiredUIDs[uid]; desired {
						// Same object, now served via another API version.
						// Drop only the obsolete cache entry, not the object.
						delete(oldWatcher.metadataCache, uid)
						continue
					}
					uidsToDelete = append(uidsToDelete, uid)
				}

				for _, uid := range uidsToDelete {
					wm.deleteCachedDownstream(logger, oldWatcher, uid, oldWatcher.metadataCache[uid])
				}

				// other triggers of this policy may still own resources of this GVR:
				// keep the watcher, the ref count and the policy reference in that case
				stillReferenced := false
				for _, resource := range oldWatcher.metadataCache {
					if matchesResourcePolicy(resource, policyName) {
						stillReferenced = true
						break
					}
				}
				if stillReferenced {
					newGVRs[oldGVR] = true
					continue
				}
			}
			if _, counted := wm.refCount[oldGVR]; counted {
				wm.refCount[oldGVR]--
			}
			// stop the watcher if no other policy is using it
			if wm.refCount[oldGVR] <= 0 {
				if oldWatcher, exists := wm.dynamicWatchers[oldGVR]; exists {
					if oldWatcher.watcher != nil {
						oldWatcher.watcher.Stop()
					}
					delete(wm.dynamicWatchers, oldGVR)
				}
				delete(wm.refCount, oldGVR)
			}
		}
	}
	for _, oldKey := range oldNamespacedKeys {
		if newNamespacedKeys[oldKey] {
			continue
		}
		if oldWatcher := wm.namespacedWatchers[oldKey]; oldWatcher != nil {
			var uidsToDelete []types.UID
			for uid, resource := range oldWatcher.metadataCache {
				if !matchesResourcePolicy(resource, policyName) {
					continue
				}
				if trigger != nil && resource.Labels[common.GenerateTriggerUIDLabel] != string(trigger.UID) {
					continue
				}
				if _, desired := desiredUIDs[uid]; desired {
					delete(oldWatcher.metadataCache, uid)
					continue
				}
				uidsToDelete = append(uidsToDelete, uid)
			}
			for _, uid := range uidsToDelete {
				wm.deleteCachedDownstream(logger, oldWatcher, uid, oldWatcher.metadataCache[uid])
			}
			stillReferenced := false
			for _, resource := range oldWatcher.metadataCache {
				if matchesResourcePolicy(resource, policyName) {
					stillReferenced = true
					break
				}
			}
			if stillReferenced {
				newNamespacedKeys[oldKey] = true
				continue
			}
		}
		wm.removeWatcherRef(watcherRef{key: oldKey})
	}
	// update the policyRefs with the new GVRs
	wm.policyRefs[policyName] = make([]schema.GroupVersionResource, 0, len(newGVRs))
	for gvr := range newGVRs {
		wm.policyRefs[policyName] = append(wm.policyRefs[policyName], gvr)
	}
	wm.namespacedPolicyRefs[policyName] = make([]watcherKey, 0, len(newNamespacedKeys))
	for key := range newNamespacedKeys {
		wm.namespacedPolicyRefs[policyName] = append(wm.namespacedPolicyRefs[policyName], key)
	}
	return nil
}

// GetDownstreams retrieves all downstream resources generated by a specific policy.
func (wm *WatchManager) GetDownstreams(policyName string) []*unstructured.Unstructured {
	wm.lock.Lock()
	defer wm.lock.Unlock()

	logger := wm.log.WithValues("policyName", policyName)
	logger.V(4).Info("getting downstream resources for policy")

	var downstreams []*unstructured.Unstructured
	refs := wm.policyWatcherRefs(policyName)
	for _, ref := range refs {
		for _, resource := range ref.watcher.metadataCache {
			// identify resources managed by this specific policy via a label
			if matchesResourcePolicy(resource, policyName) {
				// InvalidateDownstreams blanks the hash and leaves the entry so a
				// later delete can still find it. It is not a live trigger.
				if resource.Hash == "" {
					continue
				}
				logger.V(4).Info("found downstream resource", "kind", resource.Data.GetKind(), "name", resource.Name, "namespace", resource.Namespace)
				// create a copy of the resource to avoid modifying the original one
				downstream := resource.Data.DeepCopy()
				downstreams = append(downstreams, downstream)
			}
		}
	}
	if len(refs) == 0 {
		logger.V(4).Info("no watchers found for policy")
	}
	return downstreams
}

// DeleteDownstreams deletes all downstream resources generated by a policy when the trigger resource is deleted.
// It will not stop the watchers, but will delete the generated resources and remove them from the metadata cache.
func (wm *WatchManager) DeleteDownstreams(policyName string, trigger *kyverno.ResourceSpec) {
	wm.lock.Lock()
	defer wm.lock.Unlock()

	logger := wm.log.WithValues("policyName", policyName)
	logger.V(2).Info("deleting downstream resources for policy")

	wm.walkDownstreams(policyName, trigger, func(watcher *watcher, uid types.UID, res Resource) {
		wm.deleteCachedDownstream(logger, watcher, uid, res)
	})

	// REST discovery may fail after a successful downstream write. Such
	// acknowledged resources have no watcher GVR, so trigger deletion must
	// clean them up from the independent UID-qualified tracking map.
	if pending := wm.unmappedAcknowledged[policyName]; pending != nil {
		for uid, res := range pending {
			if !matchesResourcePolicy(res, policyName) {
				continue
			}
			if trigger != nil && res.Labels[common.GenerateTriggerUIDLabel] != string(trigger.UID) {
				continue
			}
			// Mirror mapped trigger deletion: use the recorded UID to guard
			// against deleting a same-name replacement in the API server.
			if err := wm.deleteResourceWithUID(res, uid); err != nil && !apierrors.IsNotFound(err) {
				logger.Error(err, "failed to delete unmapped downstream", "name", res.Name, "namespace", res.Namespace)
				continue // keep this acknowledgement for a later retry
			}
			delete(pending, uid)
		}
		if len(pending) == 0 {
			delete(wm.unmappedAcknowledged, policyName)
		}
	}
}

// InvalidateDownstreams invalidates all downstream resources generated by a policy from the metadata cache without
// deleting the actual resources. Invalidated resources are not restored after an update or a deletion.
// This is used when the policy is updated to generate different resources to avoid
// restoring stale resources from the cache.
func (wm *WatchManager) InvalidateDownstreams(policyName string, trigger *kyverno.ResourceSpec) {
	wm.lock.Lock()
	defer wm.lock.Unlock()

	logger := wm.log.WithValues("policyName", policyName)
	logger.V(2).Info("invalidating downstream resources for policy from metadata cache")

	wm.walkDownstreams(policyName, trigger, func(watcher *watcher, uid types.UID, res Resource) {
		logger.V(4).Info("invalidating downstream resource from metadata cache", "kind", res.Data.GetKind(), "name", res.Name, "namespace", res.Namespace)
		// Setting the hash to an empty string indicates that the resource is no longer valid and should not be restored from the cache.
		// We keep it in the cache so that we can delete it later if it is no longer part of the policy's downstream resources.
		res.Hash = ""
		watcher.metadataCache[uid] = res
	})
}

// SuppressDownstreamRecreation prevents a stale acknowledged downstream from
// being recreated by a watch delete event while UID-preconditioned cleanup runs.
// Failed deletes retain an invalidated cache record for a later retry.
func (wm *WatchManager) SuppressDownstreamRecreation(policyKey string, uid types.UID) {
	wm.lock.Lock()
	defer wm.lock.Unlock()
	for _, ref := range wm.policyWatcherRefs(policyKey) {
		if res, found := ref.watcher.metadataCache[uid]; found && matchesResourcePolicy(res, policyKey) {
			res.Hash = ""
			ref.watcher.metadataCache[uid] = res
		}
	}
}

// ForgetDownstreamUID removes only a verified, obsolete cached identity after
// its server-side deletion succeeds (or the API confirms it is already gone).
func (wm *WatchManager) ForgetDownstreamUID(policyKey string, uid types.UID) {
	wm.lock.Lock()
	defer wm.lock.Unlock()
	if pending := wm.unmappedAcknowledged[policyKey]; pending != nil {
		delete(pending, uid)
		if len(pending) == 0 {
			delete(wm.unmappedAcknowledged, policyKey)
		}
	}
	for _, ref := range wm.policyWatcherRefs(policyKey) {
		if res, found := ref.watcher.metadataCache[uid]; found && matchesResourcePolicy(res, policyKey) {
			delete(ref.watcher.metadataCache, uid)
		}
		stillOwned := false
		for _, res := range ref.watcher.metadataCache {
			if matchesResourcePolicy(res, policyKey) {
				stillOwned = true
				break
			}
		}
		if !stillOwned {
			wm.removePolicyWatcherRef(policyKey, ref.key)
			wm.removeWatcherRef(ref)
		}
	}
}

func (wm *WatchManager) walkDownstreams(policyName string, trigger *kyverno.ResourceSpec, walkFunc func(watcher *watcher, uid types.UID, res Resource)) {
	for _, ref := range wm.policyWatcherRefs(policyName) {
		var uids []types.UID
		for uid, resource := range ref.watcher.metadataCache {
			// identify resources managed by this specific policy via a label
			if matchesResourcePolicy(resource, policyName) {
				if trigger == nil || resource.Labels[common.GenerateTriggerUIDLabel] == string(trigger.UID) {
					uids = append(uids, uid)
				}
			}
		}

		for _, uid := range uids {
			walkFunc(ref.watcher, uid, ref.watcher.metadataCache[uid])
		}
	}
}

// CleanupStaleDownstreams deletes downstream resources that were previously
// generated by the given policy for the given trigger but are no longer part
// of the desired set of generated resources. It is used on trigger updates
// with synchronization enabled, so that resources removed from the desired
// set are cleaned up without deleting and recreating the ones still desired.
func (wm *WatchManager) CleanupStaleDownstreams(policyName string, trigger *kyverno.ResourceSpec, desired []*unstructured.Unstructured) {
	wm.lock.Lock()
	defer wm.lock.Unlock()

	logger := wm.log.WithValues("policyName", policyName)
	desiredKeys := make(map[string]struct{}, len(desired))
	for _, res := range desired {
		desiredKeys[downstreamKey(res.GroupVersionKind(), res.GetNamespace(), res.GetName())] = struct{}{}
	}
	for _, ref := range wm.policyWatcherRefs(policyName) {
		watcher := ref.watcher
		var uidsToDelete []types.UID
		for uid, resource := range watcher.metadataCache {
			// identify resources managed by this specific policy and trigger via labels
			if !matchesResourcePolicy(resource, policyName) {
				continue
			}
			if trigger != nil && resource.Labels[common.GenerateTriggerUIDLabel] != string(trigger.UID) {
				continue
			}
			if _, ok := desiredKeys[downstreamKey(resource.Data.GroupVersionKind(), resource.Namespace, resource.Name)]; !ok {
				uidsToDelete = append(uidsToDelete, uid)
			}
		}
		for _, uid := range uidsToDelete {
			wm.deleteCachedDownstream(logger, watcher, uid, watcher.metadataCache[uid])
		}
	}
}

// matchesResourcePolicy prefers the verified owner from watcher registration,
// which also makes restored pre-scope-label downstreams safe to track.
func matchesResourcePolicy(resource Resource, policyKey string) bool {
	if resource.PolicyKey != "" {
		return resource.PolicyKey == policyKey
	}
	return matchesPolicyKey(resource.Labels, policyKey)
}

// matchesPolicyKey requires explicit scope from CEL labels; an unmarked
// namespaced-trigger resource remains ambiguous until verified by the
// controller and registered with its canonical policy key.
func matchesPolicyKey(resourceLabels map[string]string, policyKey string) bool {
	policyNamespace, policyName, err := cache.SplitMetaNamespaceKey(policyKey)
	if err != nil || resourceLabels[common.GeneratePolicyLabel] != policyName {
		return false
	}
	if scope, marked := resourceLabels[common.GeneratePolicyScopeLabel]; marked {
		if policyNamespace == "" {
			return scope == common.GeneratePolicyScopeCluster
		}
		return scope == common.GeneratePolicyScopeNamespaced &&
			common.MatchesPolicyTriggerNamespace(resourceLabels, policyNamespace)
	}
	// Historical objects without an explicit scope cannot safely be
	// attributed to either policy when a namespaced trigger is involved.
	// Fail closed rather than risk deleting another policy's downstream.
	if resourceLabels[common.GenerateTriggerNSLabel] != "" {
		return false
	}
	// An unmarked Namespace-triggered downstream could also belong to a
	// namespaced policy. Do not infer ownership without verification.
	return policyNamespace == "" && resourceLabels[common.GenerateTriggerKindLabel] != "Namespace"
}

func downstreamKey(gvk schema.GroupVersionKind, namespace, name string) string {
	return gvk.GroupKind().String() + "/" + namespace + "/" + name
}

// deleteResourceWithUID prevents a stale cache from deleting a replacement
// with the same name. Kubernetes enforces the UID precondition atomically.
func (wm *WatchManager) deleteResourceWithUID(res Resource, uid types.UID) error {
	options := metav1.DeleteOptions{}
	if uid != "" {
		options.Preconditions = &metav1.Preconditions{UID: &uid}
	}
	return wm.client.DeleteResource(context.TODO(), res.Data.GetAPIVersion(), res.Data.GetKind(), res.Namespace, res.Name, false, options)
}

// deleteCachedDownstream deletes one generated object and drops its cache entry
// when the delete succeeds or the object is already gone. Any other error keeps
// the entry so a later pass can retry.
func (wm *WatchManager) deleteCachedDownstream(logger logr.Logger, watcher *watcher, uid types.UID, res Resource) {
	logger.V(4).Info("deleting downstream resource", "kind", res.Data.GetKind(), "name", res.Name, "namespace", res.Namespace)
	err := wm.deleteResourceWithUID(res, uid)
	if err != nil && !apierrors.IsNotFound(err) {
		logger.Error(err, "failed to delete downstream resource", "name", res.Name, "namespace", res.Namespace)
		return
	}
	if apierrors.IsNotFound(err) {
		logger.V(4).Info("downstream resource already gone", "name", res.Name, "namespace", res.Namespace)
	} else {
		logger.V(4).Info("downstream resource deleted", "name", res.Name, "namespace", res.Namespace)
	}
	delete(watcher.metadataCache, uid)
}

// namespaceMissing reports whether namespace has been deleted. A cluster scoped
// downstream has no namespace, so a failed recreate keeps its cache entry.
func (wm *WatchManager) namespaceMissing(namespace string) bool {
	if namespace == "" {
		return false
	}
	_, err := wm.client.GetResource(context.TODO(), "v1", "Namespace", "", namespace)
	return apierrors.IsNotFound(err)
}

// RemoveWatchersForPolicy removes all downstream resources and watchers for a given policy name.
func (wm *WatchManager) RemoveWatchersForPolicy(policyName string, deleteDownstream bool) {
	wm.lock.Lock()
	defer wm.lock.Unlock()

	logger := wm.log.WithValues("policyName", policyName)
	logger.V(2).Info("removing policy resources and watchers")

	// An acknowledged resource can lack a GVR when REST discovery failed.
	// Policy deletion still has enough API version, kind, name and UID to
	// attempt a safe delete without relying on an active watcher.
	if pending := wm.unmappedAcknowledged[policyName]; pending != nil {
		for uid, res := range pending {
			if deleteDownstream {
				if _, cloned := res.Labels[common.GenerateSourceUIDLabel]; !cloned {
					err := wm.deleteResourceWithUID(res, uid)
					if err != nil && !apierrors.IsNotFound(err) {
						logger.Error(err, "failed to delete unmapped acknowledged downstream", "name", res.Name)
						continue
					}
				}
			}
			delete(pending, uid)
		}
		if len(pending) == 0 {
			delete(wm.unmappedAcknowledged, policyName)
		}
	}
	refs := wm.policyWatcherRefs(policyName)
	for _, ref := range refs {
		refLogger := logger.WithValues("gvr", ref.key.gvr, "namespace", ref.key.namespace)
		var uidsToDelete []types.UID
		for uid, resource := range ref.watcher.metadataCache {
			if matchesResourcePolicy(resource, policyName) {
				uidsToDelete = append(uidsToDelete, uid)
			}
		}
		for _, uid := range uidsToDelete {
			res := ref.watcher.metadataCache[uid]
			if deleteDownstream && res.Labels[common.GenerateSourceUIDLabel] == "" {
				refLogger.V(4).Info("deleting downstream resource", "kind", res.Data.GetKind(), "name", res.Name, "namespace", res.Namespace)
				if err := wm.deleteResourceWithUID(res, uid); err != nil {
					refLogger.Error(err, "failed to delete downstream resource", "name", res.Name, "namespace", res.Namespace)
				} else {
					refLogger.V(4).Info("downstream resource deleted", "name", res.Name, "namespace", res.Namespace)
				}
			}
			delete(ref.watcher.metadataCache, uid)
		}
		wm.removePolicyWatcherRef(policyName, ref.key)
		wm.removeWatcherRef(ref)
	}
	for _, gvr := range append([]schema.GroupVersionResource(nil), wm.policyRefs[policyName]...) {
		if wm.dynamicWatchers[gvr] == nil {
			ref := watcherRef{key: watcherKey{gvr: gvr}}
			wm.removePolicyWatcherRef(policyName, ref.key)
			wm.removeWatcherRef(ref)
		}
	}
	for _, key := range append([]watcherKey(nil), wm.namespacedPolicyRefs[policyName]...) {
		if wm.namespacedWatchers[key] == nil {
			ref := watcherRef{key: key}
			wm.removePolicyWatcherRef(policyName, ref.key)
			wm.removeWatcherRef(ref)
		}
	}
	for triggerKey, refs := range wm.sourceTriggerRefs[policyName] {
		for key := range refs {
			wm.removeSourceWatcherOwnership(policyName, triggerKey, key)
		}
	}
	for _, key := range append([]watcherKey(nil), wm.sourcePolicyRefs[policyName]...) {
		wm.removeSourceWatcherRef(policyName, key)
	}
	delete(wm.sourceTriggerRefs, policyName)
	if len(refs) == 0 {
		logger.V(4).Info("no watchers found for policy")
	}
}

// StopWatchers stops all dynamic watchers and clears the internal state.
func (wm *WatchManager) StopWatchers() {
	wm.lock.Lock()
	defer wm.lock.Unlock()
	for _, watcher := range wm.dynamicWatchers {
		if watcher.watcher != nil {
			watcher.watcher.Stop()
		}
	}
	for _, watcher := range wm.namespacedWatchers {
		if watcher.watcher != nil {
			watcher.watcher.Stop()
		}
	}
	wm.dynamicWatchers = map[schema.GroupVersionResource]*watcher{}
	wm.namespacedWatchers = map[watcherKey]*watcher{}
	wm.policyRefs = map[string][]schema.GroupVersionResource{}
	wm.namespacedPolicyRefs = map[string][]watcherKey{}
	wm.sourcePolicyRefs = map[string][]watcherKey{}
	wm.sourceTriggerRefs = map[string]map[string]map[watcherKey]struct{}{}
	wm.refCount = map[schema.GroupVersionResource]int{}
	wm.namespacedRefCount = map[watcherKey]int{}
	wm.sourceRefCount = map[watcherKey]int{}
	wm.unmappedAcknowledged = map[string]map[types.UID]Resource{}
}

func (wm *WatchManager) startWatcherWithCache(resource *unstructured.Unstructured, gvr schema.GroupVersionResource, namespace string, metadataCache map[types.UID]Resource) (*watcher, error) {
	if metadataCache == nil {
		metadataCache = map[types.UID]Resource{}
	}
	metadataCache[resource.GetUID()] = Resource{
		Name:      resource.GetName(),
		Namespace: resource.GetNamespace(),
		Labels:    resource.GetLabels(),
		Hash:      reportutils.CalculateResourceHash(*resource),
		Data:      resource,
		// keep the setting SyncWatchers recorded when it restarts a watcher with this cache
		ServerSideApply: metadataCache[resource.GetUID()].ServerSideApply,
		PolicyKey:       metadataCache[resource.GetUID()].PolicyKey,
	}
	resourceVersion := resource.GetResourceVersion()
	key := watcherKey{gvr: gvr, namespace: namespace}
	logger := wm.log.WithValues("resourceVersion", resourceVersion, "gvr", gvr, "namespace", namespace)
	logger.V(2).Info("start watcher ...")
	watchFunc := func(options metav1.ListOptions) (watch.Interface, error) {
		logger.V(3).Info("creating watcher...")
		resourceClient := wm.client.GetDynamicInterface().Resource(gvr)
		var watch watch.Interface
		var err error
		if namespace == "" {
			watch, err = resourceClient.Watch(context.Background(), options)
		} else {
			watch, err = resourceClient.Namespace(namespace).Watch(context.Background(), options)
		}
		if err != nil {
			logger.Error(err, "failed to watch")
		}
		return watch, err
	}
	watchInterface, err := watchTools.NewRetryWatcherWithContext(context.TODO(), resourceVersion, &cache.ListWatch{WatchFunc: watchFunc})
	if err != nil {
		logger.Error(err, "failed to create watcher")
		return nil, err
	} else {
		w := &watcher{
			watcher:       watchInterface,
			metadataCache: metadataCache,
		}
		go func(key watcherKey, thisWatcher *watcher) {
			defer func() {
				logger.V(2).Info("watcher stopped")
				wm.lock.Lock()
				defer wm.lock.Unlock()
				if wm.watcherFor(key) == thisWatcher {
					thisWatcher.watcher = nil
				}
			}()
			for event := range watchInterface.ResultChan() {
				switch event.Type {
				case watch.Added:
					wm.handleAdd(event.Object.(*unstructured.Unstructured), gvr)
				case watch.Modified:
					wm.handleUpdate(event.Object.(*unstructured.Unstructured), gvr)
				case watch.Deleted:
					wm.handleDelete(event.Object.(*unstructured.Unstructured), gvr)
				case watch.Error:
					logger.Error(errors.New("watch error event received"), "watch error event received", "event", event.Object)
				}
			}
		}(key, w)
		return w, nil
	}
}

func (wm *WatchManager) handleAdd(obj *unstructured.Unstructured, gvr schema.GroupVersionResource) {
	wm.log.V(4).Info("Resource added", "name", obj.GetName(), "namespace", obj.GetNamespace())
}

func (wm *WatchManager) updateDownstreamsForSource(obj *unstructured.Unstructured, watcher *watcher, namespace string) {
	source := obj.DeepCopy()
	source.SetUID("")
	source.SetSelfLink("")
	source.SetCreationTimestamp(metav1.Time{})
	source.SetManagedFields(nil)
	source.SetResourceVersion("")
	selector := &metav1.LabelSelector{MatchLabels: map[string]string{
		common.GenerateSourceUIDLabel: string(obj.GetUID()),
	}}
	downstreams, err := wm.client.ListResource(context.TODO(), obj.GetAPIVersion(), obj.GetKind(), namespace, selector)
	if err != nil {
		wm.log.Error(err, "failed to list downstream resources", "namespace", namespace)
		return
	}
	for _, downstream := range downstreams.Items {
		cached, exists := watcher.metadataCache[downstream.GetUID()]
		if !exists {
			continue
		}
		newResource := &unstructured.Unstructured{}
		newResource.SetUnstructuredContent(source.UnstructuredContent())
		newResource.SetName(downstream.GetName())
		newResource.SetNamespace(downstream.GetNamespace())
		newResource.SetKind(downstream.GetKind())
		newResource.SetAPIVersion(downstream.GetAPIVersion())
		newResource.SetLabels(downstream.GetLabels())
		newResource.SetResourceVersion(downstream.GetResourceVersion())
		written, err := wm.propagateToDownstream(cached.ServerSideApply, &downstream, newResource)
		if err != nil {
			wm.log.Error(err, "failed to update downstream resource", "name", downstream.GetName(), "namespace", downstream.GetNamespace())
			continue
		}
		wm.log.V(4).Info("downstream resource updated", "name", downstream.GetName(), "namespace", downstream.GetNamespace())
		hash := reportutils.CalculateResourceHash(*newResource)
		if cached.ServerSideApply && written != nil {
			hash = reportutils.CalculateResourceHash(*written)
		}
		watcher.metadataCache[downstream.GetUID()] = Resource{
			Name: downstream.GetName(), Namespace: downstream.GetNamespace(), Labels: downstream.GetLabels(),
			Hash: hash, Data: newResource, ServerSideApply: cached.ServerSideApply, PolicyKey: cached.PolicyKey,
		}
		wm.log.V(4).Info("resource metadata updated", "name", downstream.GetName(), "namespace", downstream.GetNamespace(), "hash", hash)
	}
}

func (wm *WatchManager) handleUpdate(obj *unstructured.Unstructured, gvr schema.GroupVersionResource) {
	wm.lock.Lock()
	defer wm.lock.Unlock()

	wm.log.V(4).Info("Resource updated", "name", obj.GetName(), "namespace", obj.GetNamespace())
	refs := wm.watcherRefsForGVR(gvr)
	uid := obj.GetUID()
	for _, ref := range refs {
		if _, exists := ref.watcher.metadataCache[uid]; !exists {
			continue
		}
		cached := ref.watcher.metadataCache[uid]
		if cached.Hash == "" || cached.Hash == reportutils.CalculateResourceHash(*obj) {
			return
		}
		policyKey := cached.PolicyKey
		if policyKey == "" {
			policyKey = cached.Labels[common.GeneratePolicyLabel]
		}
		key := generateKey(policyKey, types.UID(cached.Labels[common.GenerateTriggerUIDLabel]))
		if pending := wm.pendingGenerates[key]; pending != nil {
			pending.skipped[uid] = skippedUpdate{gvr: gvr, namespace: obj.GetNamespace(), obj: obj.DeepCopy()}
			wm.log.V(4).Info("downstream resource changed while its own generate write is in flight, skipping revert", "name", obj.GetName(), "namespace", obj.GetNamespace())
			return
		}
		wm.revertDownstream(ref.watcher, uid, obj)
		return
	}
	for _, ref := range refs {
		if len(ref.watcher.metadataCache) == 0 {
			continue
		}
		wm.updateDownstreamsForSource(obj, ref.watcher, ref.key.namespace)
	}
}

// revertDownstream restores the cached desired state of a downstream. The caller
// must hold wm.lock.
func (wm *WatchManager) revertDownstream(watcher *watcher, uid types.UID, obj *unstructured.Unstructured) {
	wm.log.V(4).Info("downstream resource updated by user, reverting changes", "name", obj.GetName(), "namespace", obj.GetNamespace())
	cached := watcher.metadataCache[uid]
	var err error
	if cached.ServerSideApply {
		// Apply what the generate field manager applied before. Server-side apply leaves
		// what other managers own on the object alone, and an apply that changes nothing
		// is not written, so sync does not fight a controller that keeps its own metadata
		// on the downstream, like the annotation Crossplane keeps on a Usage.
		var applied *unstructured.Unstructured
		if applied, err = wm.applyDownstream(appliedConfiguration(cached.Data, obj)); err == nil && applied != nil {
			// Track the object as the apply left it, with what other managers own still on it,
			// so their next update is not taken for drift again. The desired content stays as
			// the policy generated it.
			cached.Hash = reportutils.CalculateResourceHash(*applied)
			watcher.metadataCache[uid] = cached
		}
	} else {
		// create a copy of the resource to avoid modifying the cache
		downstream := cached.Data.DeepCopy()
		// clean up parameters that shouldn't be copied
		downstream.SetUID("")
		downstream.SetSelfLink("")
		downstream.SetCreationTimestamp(metav1.Time{})
		downstream.SetManagedFields(nil)
		// Carry the resourceVersion of the object we just observed. The cached copy holds the
		// resourceVersion from when it was generated, which is stale by now, and an empty one
		// is accepted only by some built-in kinds: custom resources, and built-ins such as
		// PodDisruptionBudget, reject an update without one, which left them unsynced.
		downstream.SetResourceVersion(obj.GetResourceVersion())
		// Finalizers and owner references are not part of the drift check and belong to whoever
		// set them, such as the finalizer Crossplane adds to a Usage, so keep the live ones.
		downstream.SetFinalizers(obj.GetFinalizers())
		downstream.SetOwnerReferences(obj.GetOwnerReferences())
		_, err = wm.client.UpdateResource(context.TODO(), downstream.GetAPIVersion(), downstream.GetKind(), downstream.GetNamespace(), downstream, false)
	}
	if err != nil {
		wm.log.Error(err, "failed to revert downstream resource", "name", obj.GetName(), "namespace", obj.GetNamespace())
	} else {
		wm.log.V(4).Info("downstream resource reverted", "name", obj.GetName(), "namespace", obj.GetNamespace())
	}
}

// propagateToDownstream writes a changed source's content to one of its downstreams. A policy
// using server-side apply applies it. The labels are the live downstream's, so the apply keeps
// only the ones Kyverno applied, along with the owner references and finalizers Kyverno applied
// before, since leaving those out of the apply would remove them. Otherwise the downstream is
// replaced with an update.
func (wm *WatchManager) propagateToDownstream(serverSideApply bool, downstream, newResource *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	if !serverSideApply {
		return wm.client.UpdateResource(context.TODO(), newResource.GetAPIVersion(), newResource.GetKind(), newResource.GetNamespace(), newResource, false)
	}
	cfg := applyConfiguration(newResource)
	if applied, ok := appliedByGenerate(downstream); ok {
		cfg.SetLabels(onlyKeys(cfg.GetLabels(), applied.labels))
		cfg.SetOwnerReferences(applied.ownerReferencesOf(downstream))
		cfg.SetFinalizers(applied.finalizersOf(downstream))
	} else {
		cfg.SetLabels(generateLabels(cfg.GetLabels()))
	}
	return wm.applyDownstream(cfg)
}

// applyDownstream server-side applies cfg as the field manager generate uses.
func (wm *WatchManager) applyDownstream(cfg *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	return wm.client.ApplyResource(context.TODO(), cfg.GetAPIVersion(), cfg.GetKind(), cfg.GetNamespace(), cfg.GetName(), cfg, false, "generate")
}

// applyConfiguration returns the content of a generated object to apply: its name, namespace,
// labels, annotations and every field outside metadata and status. Server-set metadata,
// finalizers and owner references are left out.
func applyConfiguration(obj *unstructured.Unstructured) *unstructured.Unstructured {
	src := obj.DeepCopy()
	out := &unstructured.Unstructured{Object: map[string]interface{}{}}
	for field, value := range src.Object {
		if field != "metadata" && field != "status" {
			out.Object[field] = value
		}
	}
	out.SetName(src.GetName())
	out.SetNamespace(src.GetNamespace())
	out.SetLabels(src.GetLabels())
	out.SetAnnotations(src.GetAnnotations())
	return out
}

// appliedConfiguration returns the configuration to revert a downstream to: the content of
// desired (the cached copy) with only the labels, annotations, owner references and finalizers
// the generate field manager applied. The cached copy can hold metadata other managers own, since
// it is refreshed from the server, so this leaves that out instead of taking it over. What Kyverno
// applied is read from the cached copy's managedFields, or from the live object's when the cached
// copy has none, as after a source change was propagated to it. Without a record of an earlier
// apply Kyverno owns nothing on the object, so the apply keeps only the labels Kyverno puts on
// every generated resource and leaves the rest of the metadata out, which removes nothing.
func appliedConfiguration(desired, live *unstructured.Unstructured) *unstructured.Unstructured {
	cfg := applyConfiguration(desired)
	record := desired
	applied, ok := appliedByGenerate(desired)
	if !ok {
		record = live
		applied, ok = appliedByGenerate(live)
	}
	if ok {
		cfg.SetLabels(onlyKeys(desired.GetLabels(), applied.labels))
		cfg.SetAnnotations(onlyKeys(desired.GetAnnotations(), applied.annotations))
		cfg.SetOwnerReferences(applied.ownerReferencesOf(record))
		cfg.SetFinalizers(applied.finalizersOf(record))
	} else {
		cfg.SetLabels(generateLabels(desired.GetLabels()))
		cfg.SetAnnotations(nil)
	}
	return cfg
}

// generateLabels returns the labels Kyverno puts on every generated resource: the managed-by
// label and the generate.kyverno.io ones.
func generateLabels(labels map[string]string) map[string]string {
	var out map[string]string
	for k, v := range labels {
		if k == kyverno.LabelAppManagedBy || strings.HasPrefix(k, "generate.kyverno.io/") {
			if out == nil {
				out = map[string]string{}
			}
			out[k] = v
		}
	}
	return out
}

// generateFieldManager is the field manager generate applies with (dclient prefixes "kyverno-").
const generateFieldManager = "kyverno-generate"

// appliedMetadata is the metadata the generate field manager owns on an object.
type appliedMetadata struct {
	labels      map[string]bool
	annotations map[string]bool
	finalizers  map[string]bool
	ownerUIDs   map[types.UID]bool
}

// appliedByGenerate reads which labels, annotations, owner references and finalizers the generate
// field manager applied to obj, from its server-side apply entry in managedFields. It reports
// false when obj has no such entry, e.g. when it was created without server-side apply.
func appliedByGenerate(obj *unstructured.Unstructured) (appliedMetadata, bool) {
	for _, entry := range obj.GetManagedFields() {
		if entry.Manager != generateFieldManager || entry.Operation != metav1.ManagedFieldsOperationApply || entry.Subresource != "" || entry.FieldsV1 == nil {
			continue
		}
		var fields struct {
			Metadata struct {
				Labels          map[string]json.RawMessage `json:"f:labels"`
				Annotations     map[string]json.RawMessage `json:"f:annotations"`
				OwnerReferences map[string]json.RawMessage `json:"f:ownerReferences"`
				Finalizers      map[string]json.RawMessage `json:"f:finalizers"`
			} `json:"f:metadata"`
		}
		if err := json.Unmarshal(entry.FieldsV1.Raw, &fields); err != nil {
			return appliedMetadata{}, false
		}
		applied := appliedMetadata{
			labels:      fieldNames(fields.Metadata.Labels),
			annotations: fieldNames(fields.Metadata.Annotations),
			finalizers:  map[string]bool{},
			ownerUIDs:   map[types.UID]bool{},
		}
		// owner references are keyed by uid, k:{"uid":"..."}
		for key := range fields.Metadata.OwnerReferences {
			var ref struct {
				UID types.UID `json:"uid"`
			}
			if value, found := strings.CutPrefix(key, "k:"); found && json.Unmarshal([]byte(value), &ref) == nil {
				applied.ownerUIDs[ref.UID] = true
			}
		}
		// finalizers are a set of values, v:"..."
		for key := range fields.Metadata.Finalizers {
			var name string
			if value, found := strings.CutPrefix(key, "v:"); found && json.Unmarshal([]byte(value), &name) == nil {
				applied.finalizers[name] = true
			}
		}
		return applied, true
	}
	return appliedMetadata{}, false
}

func (a appliedMetadata) ownerReferencesOf(obj *unstructured.Unstructured) []metav1.OwnerReference {
	var refs []metav1.OwnerReference
	for _, ref := range obj.GetOwnerReferences() {
		if a.ownerUIDs[ref.UID] {
			refs = append(refs, ref)
		}
	}
	return refs
}

func (a appliedMetadata) finalizersOf(obj *unstructured.Unstructured) []string {
	var finalizers []string
	for _, finalizer := range obj.GetFinalizers() {
		if a.finalizers[finalizer] {
			finalizers = append(finalizers, finalizer)
		}
	}
	return finalizers
}

// fieldNames returns the names of the f:<name> entries of a managedFields map.
func fieldNames(fields map[string]json.RawMessage) map[string]bool {
	names := make(map[string]bool, len(fields))
	for key := range fields {
		if name, found := strings.CutPrefix(key, "f:"); found {
			names[name] = true
		}
	}
	return names
}

// onlyKeys returns the entries of m whose keys are in keep.
func onlyKeys(m map[string]string, keep map[string]bool) map[string]string {
	var out map[string]string
	for k, v := range m {
		if keep[k] {
			if out == nil {
				out = map[string]string{}
			}
			out[k] = v
		}
	}
	return out
}

func (wm *WatchManager) handleDelete(obj *unstructured.Unstructured, gvr schema.GroupVersionResource) {
	wm.lock.Lock()
	defer wm.lock.Unlock()

	wm.log.V(4).Info("Resource deleted", "name", obj.GetName(), "namespace", obj.GetNamespace())
	refs := wm.watcherRefsForGVR(gvr)
	uid := obj.GetUID()
	managedBy := obj.GetLabels()[kyverno.LabelAppManagedBy] == kyverno.ValueKyvernoApp
	if managedBy {
		for _, ref := range refs {
			resource, ok := ref.watcher.metadataCache[uid]
			if !ok {
				continue
			}
			wm.log.V(4).Info("downstream resource deleted", "name", obj.GetName(), "namespace", obj.GetNamespace())
			if resource.Hash == "" {
				delete(ref.watcher.metadataCache, uid)
				return
			}
			var created *unstructured.Unstructured
			var err error
			if resource.ServerSideApply {
				created, err = wm.applyDownstream(appliedConfiguration(resource.Data, resource.Data))
			} else {
				downstream := resource.Data.DeepCopy()
				downstream.SetUID("")
				downstream.SetSelfLink("")
				downstream.SetCreationTimestamp(metav1.Time{})
				downstream.SetManagedFields(nil)
				downstream.SetResourceVersion("")
				created, err = wm.client.CreateResource(context.TODO(), downstream.GetAPIVersion(), downstream.GetKind(), downstream.GetNamespace(), downstream, false)
			}
			if err != nil {
				wm.log.Error(err, "failed to revert downstream resource", "name", obj.GetName(), "namespace", obj.GetNamespace())
				if wm.namespaceMissing(resource.Namespace) {
					delete(ref.watcher.metadataCache, uid)
				}
			} else if created != nil && created.GetUID() != "" && created.GetUID() != uid {
				ref.watcher.metadataCache[created.GetUID()] = ref.watcher.metadataCache[uid]
				delete(ref.watcher.metadataCache, uid)
			}
			return
		}
		return
	}
	for _, ref := range refs {
		if len(ref.watcher.metadataCache) == 0 {
			continue
		}
		selector := &metav1.LabelSelector{MatchLabels: map[string]string{
			common.GenerateSourceUIDLabel: string(uid),
		}}
		downstreams, err := wm.client.ListResource(context.TODO(), obj.GetAPIVersion(), obj.GetKind(), ref.key.namespace, selector)
		if err != nil {
			wm.log.Error(err, "failed to list downstream resources", "namespace", ref.key.namespace)
			continue
		}
		for _, downstream := range downstreams.Items {
			if resource, ok := ref.watcher.metadataCache[downstream.GetUID()]; ok {
				wm.deleteCachedDownstream(wm.log, ref.watcher, downstream.GetUID(), resource)
			}
		}
	}
}
