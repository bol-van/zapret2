// feeds random input to the parsers in nfq2/protocol.c

#include <stdint.h>
#include <stddef.h>
#include "protocol.h"
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
	char host[256];
	if (IsHttp(d,n)) HttpExtractHost(d,n,host,sizeof(host));
	if (IsTLSClientHello(d,n,true)) TLSHelloExtractHost(d,n,host,sizeof(host),true);
	TLSHelloExtractHostFromHandshake(d,n,host,sizeof(host),true);
	IsDNSQuery(d,n); IsDNSResponse(d,n); IsQUICInitial(d,n);
	IsDTLSClientHello(d,n); IsStunMessage(d,n); IsMTProto(d,n);
	return 0;
}