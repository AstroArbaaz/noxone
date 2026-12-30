# A small Ruby app behind the NoxOne gateway. Needs the webrick gem on Ruby 3 or newer.
require 'json'
require 'openssl'
require 'securerandom'
require 'uri'
require 'webrick'

SECRET = ENV.fetch('NOXONE_SECRET')
PAGE = File.read(File.join(__dir__, '..', 'index.html'))
USERS = {}
LOCK = Mutex.new

def hashed(password, salt)
  OpenSSL::KDF.pbkdf2_hmac(password, salt: salt, iterations: 600_000, length: 32, hash: 'SHA256')
end

def same?(a, b)
  OpenSSL.fixed_length_secure_compare(OpenSSL::Digest.digest('SHA256', a), OpenSSL::Digest.digest('SHA256', b))
end

def handle(req, res)
  reply = lambda do |status, data|
    res.status = status
    res['Content-Type'] = 'application/json'
    res.body = JSON.generate(data)
  end
  # Only the gateway knows the secret, so nobody can skip it.
  return reply.(403, why: 'Use the gateway.') unless same?(req['X-NoxOne-Secret'].to_s, SECRET)

  route = "#{req.request_method} #{req.path}"
  if route == 'GET /'
    res['Content-Type'] = 'text/html'
    return res.body = PAGE
  end
  body = req.body.to_s.empty? ? {} : JSON.parse(req.body)

  if ['POST /api/signup', 'POST /api/login'].include?(route)
    name, password, signup = body['name'].to_s, body['password'].to_s, route.end_with?('signup')
    user = USERS[name]
    if signup
      return reply.(400, why: 'Pick another name.') if name.empty? || password.empty? || user
      salt = SecureRandom.bytes(16)
      USERS[name] = { salt: salt, hash: hashed(password, salt), balance: 1000, email: '' }
    elsif !user || !same?(hashed(password, user[:salt]), user[:hash])
      return reply.(401, why: 'Wrong name or password.')
    end
    # Tell the gateway who signed in. trusted=1 only right after signup.
    res['X-NoxOne-Login'] = URI.encode_www_form(id: name, name: name, trusted: signup ? 1 : 0)
    return reply.(200, ok: true)
  end

  # The gateway has already checked the session and the rule for this route.
  user = USERS[URI.decode_www_form_component(req['X-NoxOne-User'].to_s.gsub('+', '%2B'))]
  return reply.(401, why: 'Sign in first.') unless user

  case route
  when 'GET /api/me' then reply.(200, balance: user[:balance], email: user[:email])
  when 'POST /api/transfer'
    amount = body['amount']
    return reply.(400, why: 'Invalid amount.') unless amount.is_a?(Integer) && amount.between?(1, user[:balance])
    user[:balance] -= amount
    reply.(200, balance: user[:balance])
  when 'POST /api/email' then reply.(200, email: user[:email] = body['email'].to_s)
  when 'POST /api/logout'
    res['X-NoxOne-Logout'] = '1'
    reply.(200, ok: true)
  else reply.(404, why: 'Not found.')
  end
end

port = Integer(ENV.fetch('PORT', '8000'))
server = WEBrick::HTTPServer.new(BindAddress: '127.0.0.1', Port: port, AccessLog: [], Logger: WEBrick::Log.new(File::NULL))
server.mount_proc('/') { |req, res| LOCK.synchronize { handle(req, res) } }
%w[INT TERM].each { |signal| trap(signal) { server.shutdown } }
puts "Ruby app on port #{port}"
$stdout.flush
server.start
