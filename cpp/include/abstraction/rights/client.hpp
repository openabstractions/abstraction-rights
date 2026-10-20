#pragma once
#include <abstraction/rights/api/rec.h>
#include <abstraction/ipc/frame.hpp>
namespace abstraction::rights {
class Client {
public:
 explicit Client(std::string endpoint):transport_(std::move(endpoint),ipc::kDefaultCallBudgetMs,ipc::kDefaultMaxFrame){}
 Client(std::string endpoint,ipc::Deadline deadline):transport_(std::move(endpoint),deadline,ipc::kDefaultMaxFrame){}
 Client with_server_expectation(std::optional<ipc::ServerExpectation> server) const {auto copy=*this;copy.transport_=transport_.with_server_expectation(std::move(server));return copy;}
 Client with_cancellation(ipc::CancellationToken token)const{auto copy=*this;copy.transport_=transport_.with_cancellation(std::move(token));return copy;}
 api::Decision decide(const std::string& action,const std::string& resource)const{
  auto transport=transport_;api::AuthorizationClient<ipc::FrameTransport> client(transport);return client.decide(action,resource);
 }
private:
 ipc::FrameTransport transport_;
};
}
