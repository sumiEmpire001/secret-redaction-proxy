#pragma once
#include <cstddef>
#include <cstring>
#include <string>
namespace redaction {
enum Result { OK, INVALID_INPUT, OUTPUT_TOO_LARGE };
inline bool eq(char a,char b) { if(a>='A'&&a<='Z') a=char(a-'A'+'a'); if(b>='A'&&b<='Z') b=char(b-'A'+'a'); return a==b; }
inline bool key_at(const std::string& s,std::size_t p,const char* key) {
  std::size_t i=0; while(key[i] && p+i<s.size() && eq(s[p+i],key[i])) ++i;
  return key[i]=='\0' && p+i<s.size() && s[p+i]=='=';
}
inline Result redact(const std::string& input,std::string& output,std::size_t limit=4096) {
  if(input.size()>limit) return INVALID_INPUT;
  std::string tmp; tmp.reserve(input.size());
  const char* keys[]={"password","token","api_key","secret"};
  for(std::size_t i=0;i<input.size();) {
    bool matched=false;
    for(std::size_t k=0;k<4;++k) if(key_at(input,i,keys[k])) {
      std::size_t end=i; while(end<input.size() && input[end]!='&' && input[end]!=' ' && input[end]!='\n' && input[end]!='\r' && input[end]!=',' && input[end]!=';') ++end;
      tmp.append(input,i, std::strlen(keys[k])+1); tmp += "[REDACTED]"; i=end; matched=true; break;
    }
    if(!matched) tmp+=input[i++];
    if(tmp.size()>limit) return OUTPUT_TOO_LARGE;
  }
  output.swap(tmp); return OK;
}
}
