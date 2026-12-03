package Mojo::OAuth2::Metadata;

use 5.020;
use warnings;
use experimental qw/signatures postderef lexical_subs/;

use Carp;
use Crypt::JWT 0.038 'decode_jwt';
use Mojo::JSON 'decode_json';
use Mojo::URL;
use Mojo::UserAgent;
use Mojo::Util 'term_escape';
use Scalar::Util 'weaken';
use Sub::Util 'set_subname';

use Mojo::OAuth2;

sub _metadata_url($class, $target_base, %options) {
	my $prefix = $options{prefix} // 'oauth-authorization-server';
	my $url = Mojo::URL->new($target_base);
	my $path = join '/', '', '.well-known', $prefix, $url->path->leading_slash(0)->to_string;
	$url->path($path);
	return $url;
}

sub new_from_discovery($class, $target_base, %options) {
	my $url = $options{well_known_url} // $class->_metadata_url($target_base, %options);
	$options{ua} //= Mojo::UserAgent->new;
	my $request = $options{ua}->get($url);
	my $response = $request->result;
	croak 'Error: '. $response->code if not $response->is_success;
	my $config = $response->json or croak 'No configuration received';
	croak 'Error: non-matching issuer' if not defined $config->{issuer} or $config->{issuer} ne $target_base;
	return $class->new_from_config($config, %options);
}

my @urls = qw/
	issuer authorization_endpoint token_endpoint userinfo_endpoint registration_endpoint jwks_uri op_policy_uri op_tos_uri
	device_authorization_endpoint revocation_endpoint introspection_endpoint service_documentation 
	/;

my @scalars = map { $_ . '_supported' } qw/request_parameter request_uri_parameter authorization_response_iss_parameter/;

my @arrays = map { $_ . '_supported' } qw/
	scopes response_types response_modes grant_types code_challenge_methods
	token_endpoint_auth_methods token_endpoint_auth_signing_alg_values
	revocation_endpoint_auth_methods revocation_endpoint_auth_signing_alg_values
	introspection_endpoint_auth_methods introspection_endpoint_auth_signing_alg_values
	/;

sub _validate_values($self, $config) {
	croak 'issuer not defined' if not defined $config->{issuer};

	for my $name (@scalars, @urls) {
		croak "$name should be a scalar" if ref $config->{$name};
	}
	for my $name (@arrays) {
		croak "$name should be an array" if defined $config->{$name} && ref $config->{$name} ne 'ARRAY';
	}
}

sub new_from_config($class, $config, %options) {
	$options{ua} //= Mojo::UserAgent->new;
	if ($config->{jwks_uri}) {
		my $request = $options{ua}->get($config->{jwks_uri});
		my $response = $request->result;
		croak 'Could not fetch JSON Web Key Set at ' . term_escape($config->{jwks_uri}) if not $response->is_success or not $response->json;
		my $self = $class->new($config, %options, jwks => $response->json);
		$self->_schedule_jwks_fetch($options{jwks_refresh} // 6 * 60 * 60);
		return $self;
	} else {
		return $class->new($config, %options);
	}
}

sub _schedule_jwks_fetch($self, $timeout) {
	my $this = $self;
	weaken($this);
	$self->{jwks_fetcher} = Mojo::Promise->timer($timeout)->then(sub () {
		if (my $self = $this) {
			$self->{ua}->get_p($self->{config}{jwks_uri})->then(sub ($request) {
				if (my $self = $this) {
					my $response = $request->result;
					my $keys = $response->is_success && $response->json;
					$self->{jwks} = $keys if $keys;
					$self->_schedule_jwks_fetch($timeout);
				}
			})->catch(sub () {
				if (my $self = $this) {
					$self->_schedule_jwks_fetch($timeout);
				}
			});
		}
	});
}

sub new($class, $config, %options) {
	$class->_validate_values($config);
	$options{ua} //= Mojo::UserAgent->new;
	return bless {
		config => $config,
		%options{ qw/ua jwks/ },
	}, $class;
}

sub jwks($self) {
	return $self->{jwks} // croak 'No JWK Set defined';
}

my %default_for = (
	grant_types_supported                 => [qw/authorization_code/],
	token_endpoint_auth_methods_supported => [qw/client_secret_basic/],
	response_modes_supported              => [qw/query fragment/],
);

for my $name (@scalars, @urls) {
	my $sub = sub ($self, $default = undef) { return $self->{config}{$name} // $default // $default_for{$name} };
	no strict 'refs';
	*{$name} = set_subname($name, $sub);
}

for my $name (@arrays) {
	my $sub = sub ($self, $default = undef) { return ($self->{config}{$name} // $default // $default_for{$name} // [])->@* };
	no strict 'refs';
	*{$name} = set_subname($name, $sub);
}

sub _client_class {
	return 'Mojo::OAuth2';
}

sub create_client($self, %options) {
	return $self->_client_class->new(%options, metadata => $self);
}

sub validate_token($self, $token, %options) {
	croak 'No token given' unless $token;
	croak 'No algorithms given' unless $options{accepted_alg};
	return decode_jwt(
		token          => $token,
		decode_payload => 1,
		accepted_alg   => $options{accepted_alg},
		kid_keys       => $self->jwks,
		verify_iss     => $self->issuer,
		verify_aud     => $options{audience},
		verify_sub     => $options{subject},
		verify_exp     => 1,
		verify_iat     => 1,
		leeway         => 30,
	);
}

1;
