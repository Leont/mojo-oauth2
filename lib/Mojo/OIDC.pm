package Mojo::OIDC;

use 5.020;
use warnings;
use experimental qw/signatures postderef lexical_subs/;

use parent 'Mojo::OAuth2';

use Carp;
use List::Util 1.33 'none';
use MIME::Base64 qw/encode_base64url/;
use Mojo::Parameters;
use Mojo::Util qw/random_bytes secure_compare/;

use Mojo::OIDC::Tokens;

sub create_authorization_request($self, %options) {
	my @scope = split / /, $options{scope} // '';
	unshift @scope, 'openid' if none { $_ eq 'openid' } @scope;
	$options{scope} = join ' ', @scope;
	$options{nonce} = encode_base64url(random_bytes(32)) if not exists $options{nonce};

	my ($url, $ticket) = $self->SUPER::create_authorization_request(%options);

	if (defined $options{nonce}) {
		my $saved = Mojo::Parameters->new($ticket);
		$url->query->append(nonce => $options{nonce});
		$saved->append(nonce => $options{nonce});
		$ticket = $saved->to_string;
	}
	for my $name (qw/prompt display max_age login_hint ui_locales acr_values/) {
		$url->query->append($name => $options{$name}) if defined $options{$name};
	}

	return ($url, $ticket);
}

sub _response_class($self) {
	return 'Mojo::OIDC::Tokens';
}

sub validate_id_token($self, $token, $ticket) {
	my @algs = grep { /^([RPE]S\d+|Ed\d+|ML-DSA-\d+)\z/ } $self->{metadata}->id_token_signing_alg_values_supported(['RS256', 'ES256']);
	my $id_claims = $self->{metadata}->validate_token($token,
		accepted_alg => \@algs,
		audience     => $self->client_id,
	);
	my $saved = Mojo::Parameters->new($ticket);
	if (defined(my $nonce = $saved->param('nonce'))) {
		croak 'Missing nonce' if not defined $id_claims->{nonce};
		croak 'Invalid nonce' if not secure_compare($id_claims->{nonce}, $nonce);
	} elsif (defined $id_claims->{nonce}) {
		croak 'No nonce given in ticket';
	}
	return $id_claims;
}

1;

=head1 SYNOPSIS

 my $metadata = Mojo::OIDC::Metadata->new_from_discovery($url);
 my $client = $metadata->create_client(client_id => 'me');
 my ($url, $ticket) = $client->create_authorization_request(%args);

 ... # Redirect to $url, and wait for a response

 my $authorization = $client->accept_authorization_response($response, $ticket);
 my $tokens = $authorization->get_tokens;
 my $id_claims = $client->validate_token($tokens->id_token, $ticket);

=head1 DESCRIPTION

This a subclass of L<Mojo::OAuth2>, specialized in interacting with OpenID Connect Identity Providers.

=method create_authorization_request

=method validate_id_token
