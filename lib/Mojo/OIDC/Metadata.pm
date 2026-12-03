package Mojo::OIDC::Metadata;

use 5.020;
use warnings;
use experimental qw/signatures postderef lexical_subs/;

use parent 'Mojo::OAuth2::Metadata';

use Carp;
use Sub::Util 'set_subname';

use Mojo::OIDC;

my @scalars = qw/
	claims_parameter_supported
	request_parameter_supported request_uri_parameter_supported require_request_uri_registration
	/;

my @arrays = map { $_ . '_supported' } qw/
	acr_values claim_types claims ui_locales claims_locales backchannel_logout frontchannel_logout
	id_token_signing_alg_values id_token_encryption_alg_values id_token_encryption_enc_values
	userinfo_signing_alg_values userinfo_encryption_alg_values userinfo_encryption_enc_values
	request_object_signing_alg_values request_object_encryption_alg_values request_object_encryption_enc_values
	/;

sub _metadata_url($class, $target_base, %options) {
	my $url = Mojo::URL->new($target_base);
	$url->path->trailing_slash(1)->merge('.well-known/openid-configuration');
	return $url;
}

sub _validate_values($self, $config) {
	croak 'jwks_uri not defined' if not defined $config->{jwks_uri};
	$self->SUPER::_validate_values($config);

	for my $name (@scalars) {
		croak "$name should be a scalar" if defined $config->{$name} && ref $config->{$name};
	}
	for my $name (@arrays) {
		croak "$name should be an array" if defined $config->{$name} && ref $config->{$name} ne 'ARRAY';
	}
}

my %default_for = (
	claims_parameter_supported       => !!0,
	request_parameter_supported      => !!0,
	request_uri_parameter_supported  => !!1,
	require_request_uri_registration => !!0,
);

for my $name (@scalars) {
	my $sub = sub ($self, $default = undef) { return $self->{$name} // $default // $default_for{$name} };
	no strict 'refs';
	*{$name} = set_subname($name, $sub);
}

for my $name (@arrays) {
	my $sub = sub ($self, $default = undef) { return ($self->{config}{$name} // $default // $default_for{$name} // [])->@* };
	no strict 'refs';
	*{$name} = set_subname($name, $sub);
}

sub _client_class {
	return 'Mojo::OIDC';
}

1;

# ABSTRACT: Metadata about an OpenID Connect Identity Provider

=head1 SYNOPSIS

 my $metadata = Mojo::OIDC::Metadata->new_from_discovery($issuer);
 my $client = $metadata->new_client(client_id => 'me');

=head1 DESCRIPTION

An object of this class contains metadata about an OpenID Connect Identity Provider; this is a subclass of L<Mojo::OAuth2::Metadata>.

It contains all methods and attributes of its parent, and additionally the following attributes:

=attr claims_parameter_supported

=attr request_parameter_supported

=attr request_uri_parameter_supported

=attr require_request_uri_registration

=attr acr_values_supported

=attr claim_types_supported

=attr claims_supported

=attr claims_locales_supported

=attr backchannel_logout_supported

=attr frontchannel_logout_supported

=attr id_token_signing_alg_values_supported

=attr id_token_encryption_alg_values_supported

=attr id_token_encryption_enc_values_supported

=attr userinfo_signing_alg_values_supported

=attr userinfo_encryption_alg_values_supported

=attr userinfo_encryption_enc_values_supported

=attr request_object_signing_alg_values_supported

=attr request_object_encryption_alg_values_supported

=attr request_object_encryption_enc_values_supported
