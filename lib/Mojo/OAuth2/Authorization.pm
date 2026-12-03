package Mojo::OAuth2::Authorization;

use 5.020;
use warnings;
use experimental qw/signatures postderef lexical_subs/;

sub new($class, %options) {
	return bless {
		%options{qw/client payload/}
	}, $class;
}

sub is_success($self) {
	return !!1;
}

sub payload($self) {
	return { $self->{payload}->%* };
}

sub get_tokens($self, %options) {
	return $self->{client}->get_tokens($self->{payload}, %options);
}

sub get_tokens_p($self, %options) {
	return $self->{client}->get_tokens_p($self->{payload}, %options);
}

1;

# ABSTRACT: An OAuth2 authorization

=head1 SYNOPSIS

 my $authorization = $client->accept_authorization_response($response, $ticket);
 return if not $authorization->is_success;
 my $tokens = $authorization->get_tokens;

=head1 DESCRIPTION

An instance represents a succesfull authorization response. It is currently only used to retrieve the actual tokens.

=method is_success

 $authorization->is_success;

This always returns true.

=method get_tokens

 $authorization->get_tokens;

This will fetch the tokens from the token endpoint.

=method get_tokens_p

This will do the same thing as C<get_tokens>, but return a promise instead of waiting for the result.

=attr payload

The payload that's sent to the token endpoint.

=begin Pod::Coverage

new

=end Pod::Coverage
