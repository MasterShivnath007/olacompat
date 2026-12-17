// OlaCompat — Ola compatibility fix: TLS pinning bypass delegate proxy, synthetic 200
// for the retired root probe GET https://apps2.olacabs.com/, minimal network logging,
// and IOSSecuritySuite amIJailbroken() patch. No version/iOS spoofing.
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <Security/Security.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <libkern/OSCacheControl.h>
#include <execinfo.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>

static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;
static NSString *const kLogPath = @"/var/tmp/olacompat.txt";
static NSString *const kBodyPath = @"/var/tmp/ola_probe_body.txt";
static NSString *const kKey = @"olacompat";

static void plog(NSString *fmt, ...) {
	@autoreleasepool {
		va_list ap;
		va_start(ap, fmt);
		NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
		va_end(ap);
		if (!msg) return;
		time_t t = time(NULL);
		struct tm tmv; localtime_r(&t, &tmv);
		char ts[32]; strftime(ts, sizeof(ts), "%H:%M:%S", &tmv);
		NSString *line = [NSString stringWithFormat:@"[%s] %s\n", ts, msg.UTF8String];
		pthread_mutex_lock(&gLock);
		FILE *f = fopen(kLogPath.fileSystemRepresentation, "a");
		if (f) { fwrite(line.UTF8String, 1, strlen(line.UTF8String), f); fflush(f); fclose(f); }
		pthread_mutex_unlock(&gLock);
		NSLog(@"[olaprot] %@", msg);
	}
}

static NSString *ptrunc(NSString *s, NSUInteger n) {
	if (!s) return @"-";
	if (s.length > n) return [[s substringToIndex:n] stringByAppendingString:@"..."];
	return s;
}

static NSString *bodySnippet(NSData *d, NSUInteger n) {
	if (!d.length) return @"";
	NSString *s = [[NSString alloc] initWithData:[d subdataWithRange:NSMakeRange(0, MIN(d.length, n))] encoding:NSUTF8StringEncoding] ?: @"<binary>";
	s = [s stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
	return [s stringByReplacingOccurrencesOfString:@"\r" withString:@" "];
}

static NSString * __attribute__((unused)) stackStr(NSArray<NSString *> *syms, NSUInteger max) {
	NSMutableArray *a = [NSMutableArray array];
	NSUInteger n = MIN(syms.count, max);
	for (NSUInteger i = 0; i < n; i++) [a addObject:syms[i]];
	return [a componentsJoinedByString:@" | "];
}

@interface OlaProto : NSURLProtocol
@end

@implementation OlaProto

+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
	@try {
		NSString *scheme = request.URL.scheme.lowercaseString ?: @"";
		if (!([scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"])) return NO;
		if ([NSURLProtocol propertyForKey:kKey inRequest:request]) return NO;
		return YES;
	} @catch (NSException *e) { return NO; }
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request { return request; }

+ (BOOL)requestIsCacheEquivalent:(NSURLRequest *)a toRequest:(NSURLRequest *)b { return NO; }

static NSMutableURLRequest *taggedCopy(NSURLRequest *req) {
	NSMutableURLRequest *copy = [req mutableCopy];
	[NSURLProtocol setProperty:@YES forKey:kKey inRequest:copy];
	return copy;
}

static NSData *probeBody(void) {
	@try {
		NSString *s = [NSString stringWithContentsOfFile:kBodyPath encoding:NSUTF8StringEncoding error:NULL];
		if (s.length) {
			s = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
			if (s.length) return [s dataUsingEncoding:NSUTF8StringEncoding];
		}
	} @catch (NSException *e) {}
	return [@"{\"description\":\"OK\"}" dataUsingEncoding:NSUTF8StringEncoding];
}

- (void)startLoading {
	@autoreleasepool {
		NSURLRequest *req = self.request;
		if (!req) { [self.client URLProtocol:self didFailWithError:[NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorUnknown userInfo:nil]]; return; }
		NSString *host = req.URL.host.lowercaseString ?: @"";
		NSString *path = req.URL.path ?: @"";
		if ([host isEqualToString:@"apps2.olacabs.com"] && (path.length == 0 || [path isEqualToString:@"/"])) {
			NSData *body = probeBody();
			NSDictionary *hdrs = @{ @"Content-Type": @"application/json", @"Content-Length": [NSString stringWithFormat:@"%lu", (unsigned long)body.length] };
			NSHTTPURLResponse *resp = [[NSHTTPURLResponse alloc] initWithURL:req.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:hdrs];
			plog(@"REQ %@ %@ -> SYNTH 200 %@", req.HTTPMethod ?: @"GET", req.URL.absoluteString ?: @"<nil>", bodySnippet(body, 200));
			[self.client URLProtocol:self didReceiveResponse:resp cacheStoragePolicy:NSURLCacheStorageNotAllowed];
			[self.client URLProtocol:self didLoadData:body];
			[self.client URLProtocolDidFinishLoading:self];
			return;
		}
		NSMutableURLRequest *copy = taggedCopy(req);
		NSDictionary *h = req.allHTTPHeaderFields;
		plog(@"REQ %@ %@ hdr={app_version=%@ x-os=%@ ua=%@ auth=%@}",
			req.HTTPMethod ?: @"GET", req.URL.absoluteString ?: @"<nil>",
			ptrunc(h[@"app_version"] ?: h[@"App-Version"], 40),
			ptrunc(h[@"x-os"] ?: h[@"X-OS"], 40),
			ptrunc(h[@"User-Agent"] ?: h[@"user-agent"], 120),
			ptrunc(h[@"Authorization"] ?: h[@"authorization"], 24));
		NSURLSessionDataTask *task = [[NSURLSession sharedSession] dataTaskWithRequest:copy completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
			@autoreleasepool {
				NSInteger code = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : -1;
				NSString *cl = ([resp isKindOfClass:[NSHTTPURLResponse class]]) ? (((NSHTTPURLResponse *)resp).allHeaderFields[@"Content-Length"] ?: @"-") : @"-";
				plog(@"RESP %@ status=%ld cl=%@ bytes=%lu err=%@ data=%@",
					req.URL.absoluteString ?: @"?", (long)code, cl, (unsigned long)data.length,
					err ? [NSString stringWithFormat:@"%@ %ld %@", err.domain, (long)err.code, err.localizedDescription] : @"nil",
					bodySnippet(data, 300));
				if (err || !resp) {
					NSError *e = err ?: [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorUnknown userInfo:nil];
					[self.client URLProtocol:self didFailWithError:e];
					return;
				}
				[self.client URLProtocol:self didReceiveResponse:resp cacheStoragePolicy:NSURLCacheStorageNotAllowed];
				if (data.length) [self.client URLProtocol:self didLoadData:data];
				[self.client URLProtocolDidFinishLoading:self];
			}
		}];
		[task resume];
	}
}

- (void)stopLoading {}

@end

#pragma mark - Delegate proxy for sessionWithConfiguration:delegate:delegateQueue:

@interface OlaSessionProxy : NSObject <NSURLSessionDataDelegate, NSURLSessionTaskDelegate>
@property (nonatomic, weak) id orig;
@end

static NSMutableDictionary *gTaskData = nil;

@implementation OlaSessionProxy

- (instancetype)initWithOriginal:(id)orig {
	if ((self = [super init])) { self.orig = orig; }
	return self;
}

- (BOOL)ola_taskData:(NSData *)data shouldLog:(NSURLSessionTask *)task total:(NSUInteger *)total {
	pthread_mutex_lock(&gLock);
	if (!gTaskData) gTaskData = [NSMutableDictionary dictionary];
	NSValue *key = [NSValue valueWithPointer:(__bridge void *)task];
	NSMutableData *buf = gTaskData[key];
	if (!buf) { buf = [NSMutableData data]; gTaskData[key] = buf; }
	if (data.length) {
		NSUInteger room = 4096 > buf.length ? 4096 - buf.length : 0;
		NSUInteger take = MIN(room, data.length);
		if (take) [buf appendData:[data subdataWithRange:NSMakeRange(0, take)]];
	}
	if (total) *total = buf.length;
	pthread_mutex_unlock(&gLock);
	return YES;
}

- (NSData *)ola_takeData:(NSURLSessionTask *)task {
	pthread_mutex_lock(&gLock);
	NSValue *key = [NSValue valueWithPointer:(__bridge void *)task];
	NSMutableData *buf = gTaskData[key];
	if (buf) [gTaskData removeObjectForKey:key];
	pthread_mutex_unlock(&gLock);
	return buf ? [buf copy] : [NSData data];
}

- (BOOL)respondsToSelector:(SEL)sel {
	if ([super respondsToSelector:sel]) return YES;
	id o = self.orig;
	return o && [o respondsToSelector:sel];
}

- (id)forwardingTargetForSelector:(SEL)sel {
	id o = self.orig;
	if (o && o != self && [o respondsToSelector:sel]) return o;
	return nil;
}

- (void)ola_forward:(SEL)sel arg1:(id)a1 arg2:(id)a2 arg3:(id)a3 {
	id o = self.orig;
	if (o && o != self && [o respondsToSelector:sel]) {
		((void (*)(id, SEL, id, id, id))objc_msgSend)(o, sel, a1, a2, a3);
	}
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didReceiveResponse:(NSURLResponse *)response completionHandler:(void (^)(NSURLSessionResponseDisposition))completionHandler {
	@try {
		NSInteger code = [response isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)response).statusCode : -1;
		NSString *ct = @"-", *cl = @"-";
		if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
			NSDictionary *h = ((NSHTTPURLResponse *)response).allHeaderFields;
			ct = h[@"Content-Type"] ?: h[@"content-type"] ?: @"-";
			cl = h[@"Content-Length"] ?: h[@"content-length"] ?: @"-";
		}
		plog(@"RESP task=%@ status=%ld headers=%@/%@", dataTask.originalRequest.URL.absoluteString ?: dataTask.currentRequest.URL.absoluteString ?: @"?", (long)code, ct, cl);
		// reset buffer for this task (redirects)
		NSMutableData *empty = [NSMutableData data];
		[self ola_taskData:empty shouldLog:dataTask total:NULL];
		id o = self.orig;
		if (o && o != self && [o respondsToSelector:_cmd]) {
			__block BOOL called = NO;
			void (^guard)(NSURLSessionResponseDisposition) = ^(NSURLSessionResponseDisposition d) {
				if (called) return; called = YES;
				if (completionHandler) completionHandler(d);
			};
			((void (*)(id, SEL, id, id, id, id))objc_msgSend)(o, _cmd, session, dataTask, response, guard);
			return;
		}
		if (completionHandler) completionHandler(NSURLSessionResponseAllow);
	} @catch (NSException *e) {
		if (completionHandler) completionHandler(NSURLSessionResponseAllow);
	}
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didReceiveData:(NSData *)data {
	@try {
		NSUInteger total = 0;
		[self ola_taskData:data shouldLog:dataTask total:&total];
		plog(@"DATA task=%@ len=%lu buf=%lu", dataTask.originalRequest.URL.absoluteString ?: @"?", (unsigned long)data.length, (unsigned long)total);
	} @catch (NSException *e) {}
	[self ola_forward:@selector(URLSession:dataTask:didReceiveData:) arg1:session arg2:dataTask arg3:data];
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
	@try {
		NSString *url = task.originalRequest.URL.absoluteString ?: task.currentRequest.URL.absoluteString ?: @"?";
		NSData *body = [self ola_takeData:task];
		NSString *es = error ? [NSString stringWithFormat:@"%@ %ld %@", error.domain, (long)error.code, error.localizedDescription] : @"nil";
		plog(@"DONE %@ err=%@ body=%@", url, es, bodySnippet(body, 300));
	} @catch (NSException *e) {}
	[self ola_forward:@selector(URLSession:task:didCompleteWithError:) arg1:session arg2:task arg3:error];
}

#pragma mark - Auth challenge (diagnostics + accept server trust)

- (BOOL)ola_acceptTrust:(NSURLAuthenticationChallenge *)challenge tag:(NSString *)tag completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completionHandler {
	NSURLProtectionSpace *ps = challenge.protectionSpace;
	NSString *method = ps.authenticationMethod ?: @"";
	SecTrustRef trust = NULL;
	@try { trust = ps.serverTrust; } @catch (NSException *e) {}
	plog(@"CHALLENGE(%@) %@ method=%@ prot=%@ trust=%@ orig=%s", tag, ps.host ?: @"?", method, ps.realm ?: @"-",
		trust ? @"yes" : @"nil", self.orig ? object_getClassName(self.orig) : "nil");
	if (trust && [method rangeOfString:@"ServerTrust"].location != NSNotFound) {
		NSURLCredential *cred = [NSURLCredential credentialForTrust:trust];
		plog(@"CHALLENGE(%@) %@ -> UseCredential(trust) cred=%@", tag, ps.host ?: @"?", cred ? @"yes" : @"nil");
		if (completionHandler) completionHandler(NSURLSessionAuthChallengeUseCredential, cred);
		return YES;
	}
	return NO;
}

- (void)URLSession:(NSURLSession *)session didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completionHandler {
	__block BOOL finished = NO;
	void (^finish)(NSURLSessionAuthChallengeDisposition, NSURLCredential *) = ^(NSURLSessionAuthChallengeDisposition d, NSURLCredential *c) {
		if (finished) return;
		finished = YES;
		if (completionHandler) completionHandler(d, c);
	};
	@try {
		if ([self ola_acceptTrust:challenge tag:@"session" completionHandler:finish]) return;
		id o = self.orig;
		if (o && o != self && [o respondsToSelector:_cmd]) {
			void (^guard)(NSURLSessionAuthChallengeDisposition, NSURLCredential *) = ^(NSURLSessionAuthChallengeDisposition d, NSURLCredential *c) {
				if (finished) return;
				plog(@"CHALLENGE(session) %@ delegated disp=%ld cred=%@", challenge.protectionSpace.host ?: @"?", (long)d, c ? @"yes" : @"nil");
				finish(d, c);
			};
			((void (*)(id, SEL, id, id, id))objc_msgSend)(o, _cmd, session, challenge, guard);
			return;
		}
		finish(NSURLSessionAuthChallengePerformDefaultHandling, nil);
	} @catch (NSException *e) {
		plog(@"CHALLENGE(session) exception %@", e.reason ?: @"?");
		finish(NSURLSessionAuthChallengePerformDefaultHandling, nil);
	}
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completionHandler {
	__block BOOL finished = NO;
	void (^finish)(NSURLSessionAuthChallengeDisposition, NSURLCredential *) = ^(NSURLSessionAuthChallengeDisposition d, NSURLCredential *c) {
		if (finished) return;
		finished = YES;
		if (completionHandler) completionHandler(d, c);
	};
	@try {
		if ([self ola_acceptTrust:challenge tag:@"task" completionHandler:finish]) return;
		id o = self.orig;
		if (o && o != self && [o respondsToSelector:_cmd]) {
			void (^guard)(NSURLSessionAuthChallengeDisposition, NSURLCredential *) = ^(NSURLSessionAuthChallengeDisposition d, NSURLCredential *c) {
				if (finished) return;
				plog(@"CHALLENGE(task) %@ delegated disp=%ld cred=%@", challenge.protectionSpace.host ?: @"?", (long)d, c ? @"yes" : @"nil");
				finish(d, c);
			};
			((void (*)(id, SEL, id, id, id, id))objc_msgSend)(o, _cmd, session, task, challenge, guard);
			return;
		}
		finish(NSURLSessionAuthChallengePerformDefaultHandling, nil);
	} @catch (NSException *e) {
		plog(@"CHALLENGE(task) exception %@", e.reason ?: @"?");
		finish(NSURLSessionAuthChallengePerformDefaultHandling, nil);
	}
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didBecomeDownloadTask:(NSURLSessionDownloadTask *)downloadTask {
	[self ola_forward:@selector(URLSession:dataTask:didBecomeDownloadTask:) arg1:session arg2:dataTask arg3:downloadTask];
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didBecomeStreamTask:(NSURLSessionStreamTask *)streamTask {
	[self ola_forward:@selector(URLSession:dataTask:didBecomeStreamTask:) arg1:session arg2:dataTask arg3:streamTask];
}

@end

static IMP gOrigSessionWithConfig = NULL;

static id ola_sessionWithConfig(id self, SEL _cmd, NSURLSessionConfiguration *cfg, id delegate, NSOperationQueue *queue) {
	id pass = delegate;
	if (![delegate isKindOfClass:[OlaSessionProxy class]]) {
		pass = [[OlaSessionProxy alloc] initWithOriginal:delegate];
	}
	id s = ((id (*)(id, SEL, id, id, id))gOrigSessionWithConfig)(self, _cmd, cfg, pass, queue);
	@try {
		plog(@"SESSIONCREATE %p delegate=%s proxy=%p", s, delegate ? object_getClassName(delegate) : "nil", pass);
	} @catch (NSException *e) {}
	return s;
}

#pragma mark - NSURLSessionConfiguration: inject OlaProto into protocolClasses

static NSMethodSignature *gConfigProtoSig = nil;
static IMP gOrigConfigProto = NULL;

static id ola_config_protocolClasses(id self, SEL _cmd) {
	@try {
		NSArray *orig = ((id (*)(id, SEL))gOrigConfigProto)(self, _cmd);
		if (![orig isKindOfClass:[NSArray class]]) orig = @[];
		for (id p in orig) { if (p == [OlaProto class]) return orig; }
		NSMutableArray *a = [orig mutableCopy];
		[a addObject:[OlaProto class]];
		return a;
	} @catch (NSException *e) { return @[]; }
}

static void swiz(Class cls, SEL orig, SEL alt) {
	if (!cls) return;
	Method m1 = class_getInstanceMethod(cls, orig);
	Method m2 = class_getInstanceMethod(cls, alt);
	if (m1 && m2) method_exchangeImplementations(m1, m2);
}

static void __attribute__((unused)) swizClass(Class cls, SEL orig, SEL alt) {
	if (!cls) return;
	Method m1 = class_getClassMethod(cls, orig);
	Method m2 = class_getClassMethod(cls, alt);
	if (m1 && m2) method_exchangeImplementations(m1, m2);
}

static BOOL gSecurityPatched = NO;

static void jb_patchFunctionRetFalse(void *addr) {
	if (!addr) return;
	Dl_info info;
	if (dladdr(addr, &info) == 0 || !info.dli_fbase) return;
	vm_address_t page = (vm_address_t)((uintptr_t)addr & ~(uintptr_t)0x3FFF);
	kern_return_t kr = vm_protect(mach_task_self(), page, 0x4000, false,
		VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
	if (kr != KERN_SUCCESS) return;
	uint32_t insns[2] = { 0x52800000u /* mov w0, #0 */, 0xD65F03C0u /* ret */ };
	memcpy(addr, insns, sizeof(insns));
	sys_icache_invalidate(addr, sizeof(insns));
	vm_protect(mach_task_self(), page, 0x4000, false, VM_PROT_READ | VM_PROT_EXECUTE);
}

static BOOL jb_patchSwiftSecuritySuite(void) {
	NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
		stringByAppendingPathComponent:@"IOSSecuritySuite.framework/IOSSecuritySuite"];
	const char *fwPath = [fw fileSystemRepresentation];
	void *handle = fwPath ? dlopen(fwPath, RTLD_LAZY | RTLD_NOLOAD) : NULL;
	if (!handle && fwPath) handle = dlopen(fwPath, RTLD_LAZY);
	if (!handle) handle = dlopen(NULL, RTLD_LAZY);
	if (!handle) return NO;
	BOOL found = NO;
	const char *syms[] = {
		"$s16IOSSecuritySuiteAAC13amIJailbrokenSbyFZ",
		"$s16IOSSecuritySuiteAAC13amIJailbrokenSbyFZTD",
		NULL
	};
	for (int i = 0; syms[i]; i++) {
		void *addr = dlsym(handle, syms[i]);
		if (addr) {
			jb_patchFunctionRetFalse(addr);
			found = YES;
		}
	}
	return found;
}

static void jb_tryPatch(void) {
	if (gSecurityPatched) return;
	@try {
		if (jb_patchSwiftSecuritySuite()) gSecurityPatched = YES;
	} @catch (NSException *e) {}
}

// Defer until the app's images and Swift runtime are up; retry for late dlopen.
static void jb_scheduleRetries(void) {
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
		jb_tryPatch();
	});
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
		jb_tryPatch();
	});
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
		jb_tryPatch();
	});
}

__attribute__((constructor)) static void initTweaks(void) {
	@autoreleasepool {
		plog(@"=== olacompat loaded pid=%d bundle=%@ ===", getpid(), [NSBundle mainBundle].bundleIdentifier);
		[NSURLProtocol registerClass:[OlaProto class]];

		Class cfg = objc_getClass("NSURLSessionConfiguration");
		Method gm = class_getInstanceMethod(cfg, sel_registerName("protocolClasses"));
		if (gm) gOrigConfigProto = method_setImplementation(gm, (IMP)ola_config_protocolClasses);

		Class s1 = objc_getClass("NSURLSession");
		Method sm = class_getClassMethod(s1, sel_registerName("sessionWithConfiguration:delegate:delegateQueue:"));
		if (sm) gOrigSessionWithConfig = method_setImplementation(sm, (IMP)ola_sessionWithConfig);
		const char *concrete[] = { "__NSCFURLSession", "__NSURLSession", "_NSURLSession" };
		for (int i = 0; i < 3; i++) {
			Class c = objc_getClass(concrete[i]);
			if (c) swiz(c, sel_registerName("dataTaskWithRequest:completionHandler:"), sel_registerName("ola_dataTaskWithRequest:completionHandler:"));
		}
		plog(@"=== olacompat hooks installed ===");
		jb_tryPatch();
		jb_scheduleRetries();
	}
}
