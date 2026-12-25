// The network of the enrollment-by-address tests. The API never calls loopback
// or an address of its own machine, so a fake KVM cannot be reached at the
// address it really has, and there is no switch in the API to allow it. Here,
// below the API's own code, the documentation addresses lead to local ports:
// "192.0.2.10:80" to the port given for it, and any other one nowhere.
//
// Unit tests set `routes` and read `calls`. The e2e run loads this file into
// the API with `node -r`, with the routes in KVM_NETWORK.
const net = require("node:net");

const routes = new Map(Object.entries(JSON.parse(process.env.KVM_NETWORK ?? "{}")));
/** Every connection asked for that is not to this machine, as "address:port". */
const calls = [];
const DOCUMENTATION = /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|2001:db8:)/;

const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const options = Array.isArray(args[0]) ? args[0][0] : args[0];
  const host = options?.host;
  if (host && !["localhost", "127.0.0.1"].includes(host)) {
    const target = `${host}:${options.port}`;
    calls.push(target);
    if (DOCUMENTATION.test(host)) {
      options.host = "127.0.0.1";
      options.family = 4;
      // Nothing listens on port 1
      options.port = routes.get(target) ?? 1;
    }
  }
  return connect.apply(this, args);
};

module.exports = { routes, calls };
