#import "RSACrypto.h"

int main(void) {
    @autoreleasepool {
        NSData *input = [NSFileHandle.fileHandleWithStandardInput readDataToEndOfFile];
        NSDictionary *token = [NSJSONSerialization JSONObjectWithData:input options:0 error:NULL];
        NSString *payload = [RSACrypto verifiedJwtPayload:token[@"jwt"] publicKeyPem:token[@"key"]];
        if (payload) {
            [NSFileHandle.fileHandleWithStandardOutput writeData:[payload dataUsingEncoding:NSUTF8StringEncoding]];
        }
        return payload ? 0 : 1;
    }
}
